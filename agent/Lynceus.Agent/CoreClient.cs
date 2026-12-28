using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Lynceus.Agent;

public enum CoreStatus
{
    Ok,

    /// <summary>Not reachable, overloaded or failing: try again later. Never a verdict.</summary>
    Unavailable,

    /// <summary>No token, or the core refused it.</summary>
    Unauthorized,

    /// <summary>The core says the file is over its limit for being opened.</summary>
    TooLarge,

    /// <summary>The core refused the request or its answer was unreadable: retrying will not help.</summary>
    Rejected,
}

/// <summary>What the core said about one file. State is one of the five verdicts, never anything else.</summary>
public sealed record FileVerdict(
    string State,
    int? RiskScore,
    IReadOnlyList<string> Rules,
    string? Reason,
    bool Inspected,
    bool Persisted,
    string? Recommended,
    string? Explanation = null,
    IReadOnlyList<string>? Reasons = null,
    Guid? ActionId = null,
    bool AllowListed = false,
    int? DeeperSeconds = null);

/// <summary>A response the core proposed or recorded for one file (no path: the core never has it).</summary>
public sealed record ActionInfo(Guid Id, string State, string FileRef, string Sha256);

public sealed record CoreResult(CoreStatus Status, FileVerdict? Verdict = null, string Detail = "")
{
    /// <summary>
    /// The core took this request and failed on it (a server error, no answer in time, a connection cut mid-answer),
    /// as opposed to not being there, being busy or refusing the token: sent again, it may well fail again.
    /// </summary>
    public bool FailedOnRequest => Status == CoreStatus.Unavailable
        && (Detail is CoreClient.Timeout or CoreClient.AnswerCut || (Detail.StartsWith("HTTP ", StringComparison.Ordinal) && Detail is not ("HTTP 429" or "HTTP 503")));
}

public sealed record FlaggedMail(double At, string State, int? Score, IReadOnlyList<string> Rules);

/// <summary>What the core says about the live mailbox: a state and the recent flagged mail (rule ids only, never content).</summary>
public sealed record MailboxStatus(string State, IReadOnlyList<FlaggedMail> Flagged);

public sealed record OverrideResult(CoreStatus Status, DateTimeOffset? ExpiresAt = null, string Detail = "");

/// <summary>
/// The agent's side of POST /v1/files/analyze and /v1/files/check. Before it sends the API token, a URL or a
/// file to whatever listens on the core's port, that program must prove it is the core: it answers a fresh
/// nonce with an HMAC keyed by the token (only a program that knows the token can). Any local program can
/// bind a port the real core has left, so without this the token and everything the user browses or
/// downloads could go to an impostor. The proof is trusted for a short time and forgotten on any failure.
/// </summary>
public sealed class CoreClient(HttpClient http, Func<string?> token, bool verifyCore = true)
{
    internal const string Timeout = "timeout";
    internal const string AnswerCut = "answer_cut";
    private const int MaxResponseBytes = 1024 * 1024;
    private const long ProofValidMillis = 30_000;
    private long verifiedUntil;
    private static readonly HashSet<string> States = ["MALICIOUS", "SUSPICIOUS", "BENIGN", "UNKNOWN", "ERROR"];

    /// <summary>The file's bytes go to the core, which opens them in its sandbox.</summary>
    public async Task<CoreResult> AnalyzeAsync(
        string name, string sha256, string? originHost, ReadOnlyMemory<byte> data, CancellationToken ct, string? fileRef = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/files/analyze") { Content = new ReadOnlyMemoryContent(data) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        request.Headers.Add("X-Lynceus-Name", Uri.EscapeDataString(Clean(name)));
        request.Headers.Add("X-Lynceus-Sha256", sha256);
        if (originHost is not null)
        {
            request.Headers.Add("X-Lynceus-Origin-Host", originHost);
        }

        if (fileRef is not null)
        {
            request.Headers.Add("X-Lynceus-File-Id", fileRef);
        }

        return await SendAsync(request, ct).ConfigureAwait(false);
    }

    /// <summary>Only what the agent knows: name, size, hash, type, origin host.</summary>
    public async Task<CoreResult> CheckAsync(
        string name, long size, string sha256, string? magic, string? originHost, CancellationToken ct, string? fileRef = null)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["name"] = Clean(name),
            ["size"] = size,
            ["sha256"] = sha256,
            ["magic"] = magic,
            ["origin_host"] = originHost,
            ["file_ref"] = fileRef,
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/files/check") { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        return await SendAsync(request, ct).ConfigureAwait(false);
    }

    /// <summary>A file name cut to what the core accepts, with unpaired surrogates (legal in NTFS) replaced.</summary>
    internal static string Clean(string name)
    {
        var builder = new StringBuilder(name.Length);
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            if (char.IsHighSurrogate(c) && i + 1 < name.Length && char.IsLowSurrogate(name[i + 1]))
            {
                builder.Append(c).Append(name[++i]);
            }
            else
            {
                builder.Append(char.IsSurrogate(c) || c == '\0' ? '�' : c);
            }
        }

        var clean = builder.ToString();
        return clean.Length <= 1000 ? clean : clean[^1000..];
    }

    /// <summary>A URL the browser is about to open, judged by the same engine as everything else.</summary>
    public async Task<CoreResult> CheckUrlAsync(string url, CancellationToken ct)
    {
        using var request = JsonRequest("/v1/urls/analyze", new Dictionary<string, object?> { ["url"] = url });
        if (request is null)
        {
            return new CoreResult(CoreStatus.Rejected, Detail: "the URL cannot be encoded");
        }

        request.Headers.Add("X-Lynceus-Source", "BROWSER");
        return await SendAsync(request, ct).ConfigureAwait(false);
    }

    /// <summary>The responses in these states (PENDING, APPROVED, RESTORE_REQUESTED, ...), newest first.</summary>
    public async Task<(CoreStatus Status, IReadOnlyList<ActionInfo> Actions)> ListActionsAsync(string states, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/actions?limit=100&kind=FILE_QUARANTINE&state=" + Uri.EscapeDataString(states));
        var (status, body, _) = await SendRawAsync(request, ct).ConfigureAwait(false);
        if (status != CoreStatus.Ok)
        {
            return (status, []);
        }

        try
        {
            using var document = JsonDocument.Parse(body!);
            var list = new List<ActionInfo>();
            foreach (var item in document.RootElement.EnumerateArray().Take(100))
            {
                // this agent moves files and nothing else: an action of any other kind (email, which only the core
                // handles) is not its business, whatever the core sends. A core that does not say is an older one: files.
                if (Text(item, "kind", 24) is { } kind && kind != "FILE_QUARANTINE")
                {
                    continue;
                }

                if (Guid.TryParse(Text(item, "id", 40), out var id) && Text(item, "state", 24) is { } state
                    && Text(item, "file_ref", 32) is { } fileRef && Text(item, "sha256", 64) is { } sha)
                {
                    list.Add(new ActionInfo(id, state, fileRef, sha));
                }
            }

            return (CoreStatus.Ok, list);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            return (CoreStatus.Rejected, []);
        }
    }

    /// <summary>Ask the core to move an action on: "approve" (by policy, in auto mode).</summary>
    public async Task<CoreStatus> ApproveAsync(Guid actionId, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"/v1/actions/{actionId}/approve");
        request.Headers.Add("X-Lynceus-Actor", "policy");
        return (await SendRawAsync(request, ct).ConfigureAwait(false)).Status;
    }

    /// <summary>A one-time code the console trades for its own session (H1 A1): the API token never leaves the agent.</summary>
    public async Task<(CoreStatus Status, string? Code)> ConsoleCodeAsync(CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/console/code");
        var (status, body, _) = await SendRawAsync(request, ct).ConfigureAwait(false);
        if (status != CoreStatus.Ok)
        {
            return (status, null);
        }

        try
        {
            using var document = JsonDocument.Parse(body!);
            var code = Text(document.RootElement, "code", 128);
            return code is not null && code.Length >= 16 && code.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
                ? (CoreStatus.Ok, code)
                : (CoreStatus.Rejected, null);
        }
        catch (JsonException)
        {
            return (CoreStatus.Rejected, null);
        }
    }

    /// <summary>Tell the core what the agent did: applied, failed, restored or restore_failed (+ a reason code).</summary>
    public async Task<CoreStatus> ReportAsync(Guid actionId, string outcome, string? reason, CancellationToken ct)
    {
        using var request = JsonRequest($"/v1/actions/{actionId}/result", new Dictionary<string, object?> { ["outcome"] = outcome, ["reason"] = reason });
        return request is null ? CoreStatus.Rejected : (await SendRawAsync(request, ct).ConfigureAwait(false)).Status;
    }

    /// <summary>GET /v1/mailbox/status. A failure is a status, never "nothing flagged".</summary>
    public async Task<(CoreStatus Status, MailboxStatus? Value)> MailboxStatusAsync(CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/mailbox/status");
        var (status, body, _) = await SendRawAsync(request, ct).ConfigureAwait(false);
        if (status != CoreStatus.Ok)
        {
            return (status, null);
        }

        var parsed = ParseMailbox(body!);
        return parsed is null ? (CoreStatus.Rejected, null) : (CoreStatus.Ok, parsed);
    }

    internal static MailboxStatus? ParseMailbox(byte[] body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            var state = Text(root, "state", 32);
            if (state is null)
            {
                return null;
            }

            var flagged = new List<FlaggedMail>();
            if (root.TryGetProperty("flagged", out var list) && list.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in list.EnumerateArray().Take(50))
                {
                    var itemState = Text(item, "state", 16);
                    if (itemState is null || !item.TryGetProperty("at", out var at) || at.ValueKind != JsonValueKind.Number)
                    {
                        continue;
                    }

                    var rules = new List<string>();
                    if (item.TryGetProperty("rules", out var ruleList) && ruleList.ValueKind == JsonValueKind.Array)
                    {
                        rules.AddRange(ruleList.EnumerateArray().Take(5).Where(r => r.ValueKind == JsonValueKind.String).Select(r => r.GetString()!).Where(r => r.Length <= 100));
                    }

                    int? score = item.TryGetProperty("score", out var s) && s.ValueKind == JsonValueKind.Number && s.TryGetInt32(out var n) ? n : null;
                    flagged.Add(new FlaggedMail(at.GetDouble(), itemState, score, rules));
                }
            }

            return new MailboxStatus(state, flagged);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    /// <summary>The user chose to continue to a warned page; the core writes the audit record.</summary>
    public async Task<OverrideResult> OverrideAsync(string url, string? state, int minutes, CancellationToken ct, bool mistake = false)
    {
        var fields = new Dictionary<string, object?> { ["url"] = url, ["minutes"] = minutes, ["state"] = state };
        if (mistake)
        {
            fields["mistake"] = true; // H1 B3: the core records the verdict on this URL as a false alarm
        }

        using var request = JsonRequest("/v1/overrides", fields);
        if (request is null)
        {
            return new OverrideResult(CoreStatus.Rejected, Detail: "the URL cannot be encoded");
        }

        var (status, body, detail) = await SendRawAsync(request, ct).ConfigureAwait(false);
        if (status != CoreStatus.Ok)
        {
            return new OverrideResult(status, Detail: detail);
        }

        try
        {
            using var document = JsonDocument.Parse(body!);
            var root = document.RootElement;
            return root.GetProperty("recorded").ValueKind == JsonValueKind.True && root.GetProperty("expires_at").TryGetDateTimeOffset(out var expires)
                ? new OverrideResult(CoreStatus.Ok, expires)
                : new OverrideResult(CoreStatus.Rejected, Detail: "not recorded");
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new OverrideResult(CoreStatus.Rejected, Detail: "unreadable answer");
        }
    }

    private static HttpRequestMessage? JsonRequest(string path, Dictionary<string, object?> fields)
    {
        try
        {
            var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(fields)) };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return request;
        }
        catch (ArgumentException)
        {
            return null; // text JSON cannot hold, such as an unpaired surrogate
        }
    }

    private async Task<CoreResult> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var (status, body, detail) = await SendRawAsync(request, ct).ConfigureAwait(false);
        if (status != CoreStatus.Ok)
        {
            return new CoreResult(status, Detail: detail);
        }

        var verdict = Parse(body!);
        return verdict is null
            ? new CoreResult(CoreStatus.Rejected, Detail: "unreadable answer")
            : new CoreResult(CoreStatus.Ok, verdict);
    }

    /// <summary>Status, and the body only when the core answered 200. A failure is never turned into a verdict here.</summary>
    private async Task<(CoreStatus Status, byte[]? Body, string Detail)> SendRawAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var secret = token();
        if (string.IsNullOrEmpty(secret))
        {
            return (CoreStatus.Unauthorized, null, "no API token is configured");
        }

        if (verifyCore && !await IsTheCoreAsync(secret, ct).ConfigureAwait(false))
        {
            // nothing secret is sent: not the token, not the URL, not the file
            return (CoreStatus.Unavailable, null, "core_identity");
        }

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var read = await ReadAsync(response, ct).ConfigureAwait(false);
            if (read.Status is CoreStatus.Unavailable or CoreStatus.Unauthorized)
            {
                Interlocked.Exchange(ref verifiedUntil, 0); // prove it again before the next secret goes out
            }

            return read;
        }
        catch (Exception e) when (e is IOException or HttpRequestException { HttpRequestError: not HttpRequestError.ConnectionError, InnerException: IOException })
        {
            Interlocked.Exchange(ref verifiedUntil, 0);
            return (CoreStatus.Unavailable, null, AnswerCut); // it was there and went away while working on this
        }
        catch (HttpRequestException e)
        {
            Interlocked.Exchange(ref verifiedUntil, 0);
            return (CoreStatus.Unavailable, null, e.GetType().Name + (e.InnerException is { } inner ? "/" + inner.GetType().Name : string.Empty));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            Interlocked.Exchange(ref verifiedUntil, 0);
            return (CoreStatus.Unavailable, null, Timeout);
        }
    }

    /// <summary>GET /health?nonce=...: the answer must carry HMAC-SHA256(token, nonce). No token is sent to find out.</summary>
    private async Task<bool> IsTheCoreAsync(string secret, CancellationToken ct)
    {
        if (Environment.TickCount64 < Interlocked.Read(ref verifiedUntil))
        {
            return true;
        }

        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/health?nonce=" + nonce);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return false;
            }

            var body = await ReadLimitedAsync(response.Content, ct).ConfigureAwait(false);
            if (body is null)
            {
                return false;
            }

            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind != JsonValueKind.Object
                || !document.RootElement.TryGetProperty("proof", out var proof)
                || proof.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var expected = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.ASCII.GetBytes(nonce));
            var given = Convert.FromHexString(proof.GetString()!);
            if (!CryptographicOperations.FixedTimeEquals(expected, given))
            {
                return false;
            }

            Interlocked.Exchange(ref verifiedUntil, Environment.TickCount64 + ProofValidMillis);
            return true;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or FormatException or InvalidOperationException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }
    }

    private static async Task<(CoreStatus Status, byte[]? Body, string Detail)> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var code = (int)response.StatusCode;
        if (code == 401 || code == 403)
        {
            return (CoreStatus.Unauthorized, null, "the core refused the token");
        }

        if (response.StatusCode == HttpStatusCode.RequestEntityTooLarge)
        {
            return (CoreStatus.TooLarge, null, string.Empty);
        }

        if (code == 408 || code == 429 || code >= 500)
        {
            return (CoreStatus.Unavailable, null, $"HTTP {code}");
        }

        if (code != 200)
        {
            return (CoreStatus.Rejected, null, $"HTTP {code}");
        }

        var body = await ReadLimitedAsync(response.Content, ct).ConfigureAwait(false);
        return body is null ? (CoreStatus.Rejected, null, "unreadable answer") : (CoreStatus.Ok, body, string.Empty);
    }

    private static async Task<byte[]?> ReadLimitedAsync(HttpContent content, CancellationToken ct)
    {
        if (content.Headers.ContentLength > MaxResponseBytes)
        {
            return null;
        }

        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    internal static FileVerdict? Parse(byte[] body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            var verdict = root.GetProperty("verdict");
            var state = verdict.GetProperty("state").GetString();
            if (state is null || !States.Contains(state))
            {
                return null;
            }

            int? score = verdict.TryGetProperty("risk_score", out var s) && s.ValueKind == JsonValueKind.Number ? s.GetInt32() : null;
            var rules = new List<string>();
            var reasons = new List<string>();
            if (verdict.TryGetProperty("signals", out var signals) && signals.ValueKind == JsonValueKind.Array)
            {
                foreach (var signal in signals.EnumerateArray().Take(64))
                {
                    if (signal.TryGetProperty("rule_id", out var id) && id.ValueKind == JsonValueKind.String && id.GetString() is { Length: <= 100 } rule)
                    {
                        rules.Add(rule);
                        if (reasons.Count < 8 && Text(signal, "description", 300) is { } description)
                        {
                            reasons.Add(description);
                        }
                    }
                }
            }

            return new FileVerdict(
                state,
                score,
                rules,
                Text(root, "reason", 200),
                root.TryGetProperty("inspected", out var inspected) && inspected.ValueKind == JsonValueKind.True,
                root.TryGetProperty("persisted", out var persisted) && persisted.ValueKind == JsonValueKind.True,
                Text(verdict, "recommended_response", 200),
                Text(verdict, "explanation", 600),
                reasons,
                root.TryGetProperty("action_id", out var action) && action.ValueKind == JsonValueKind.String && Guid.TryParse(action.GetString(), out var actionId) ? actionId : null,
                root.TryGetProperty("allow_listed", out var allowed) && allowed.ValueKind == JsonValueKind.True,
                DeeperSecondsOf(root));
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    /// <summary>DA5 1b: the core is opening this page in its sandbox; ask again in this many seconds (1 to 60, else ignored).</summary>
    private static int? DeeperSecondsOf(JsonElement root) =>
        root.TryGetProperty("deeper", out var deeper) && deeper.ValueKind == JsonValueKind.Object
            && Text(deeper, "state", 16) == "running"
            && deeper.TryGetProperty("retry_after_s", out var seconds) && seconds.ValueKind == JsonValueKind.Number
            && seconds.TryGetInt32(out var n) && n is >= 1 and <= 60
            ? n
            : null;

    private static string? Text(JsonElement parent, string name, int max) =>
        parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { } text && text.Length <= max
            ? text
            : null;
}
