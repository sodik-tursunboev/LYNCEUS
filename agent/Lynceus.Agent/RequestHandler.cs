using System.Text.Json;
using Lynceus.Ipc;

namespace Lynceus.Agent;

/// <summary>Answers the extension's validated requests. A core failure is reported as such, never as a verdict.</summary>
public sealed class RequestHandler(CoreClient core, Func<PipelineStats> stats, Action<string, string>? onBadPage = null)
{
    internal const string CoreUnavailable = "core_unavailable";
    internal const string Rejected = "rejected";
    internal const string OverrideNotRecorded = "override_not_recorded";

    internal static readonly TimeSpan CoreDeadline = TimeSpan.FromSeconds(4);
    internal static readonly TimeSpan StatusDeadline = TimeSpan.FromSeconds(2); // the extension waits three for a status

    public async Task<byte[]> HandleAsync(Request request, CancellationToken ct)
    {
        switch (request.Type)
        {
            case RequestType.Status:
                var s = stats();
                var coreUp = await WithinDeadlineAsync(core.IsUpAsync, false, ct, StatusDeadline).ConfigureAwait(false);
                return Protocol.Build(
                    w =>
                    {
                        w.WriteString("agent", "ok");
                        w.WriteString("core", coreUp ? "up" : "down"); // without it pages open unchecked; an older extension ignores this field
                        w.WriteNumber("judged", s.Judged);
                        w.WriteNumber("waiting", s.WaitingForCore);
                    },
                    "status",
                    request.Id);
            case RequestType.CheckUrl:
                return await CheckUrlAsync(request, ct).ConfigureAwait(false);
            case RequestType.Override:
                return await OverrideAsync(request, ct).ConfigureAwait(false);
            default:
                return Protocol.Error(request.Id, Protocol.UnknownType);
        }
    }

    private async Task<byte[]> CheckUrlAsync(Request request, CancellationToken ct)
    {
        var result = await WithinDeadlineAsync(
            limit => core.CheckUrlAsync(request.Url!, limit), new CoreResult(CoreStatus.Unavailable, Detail: CoreClient.Timeout), ct).ConfigureAwait(false);
        if (result.Status != CoreStatus.Ok)
        {
            return Protocol.Error(request.Id, result.Status is CoreStatus.Rejected or CoreStatus.TooLarge ? Rejected : CoreUnavailable);
        }

        var v = result.Verdict!;
        Announce(request.Url!, v.State);
        return Protocol.Build(
            w =>
            {
                w.WriteString("state", v.State);
                if (v.RiskScore is { } score)
                {
                    w.WriteNumber("score", score);
                }
                else
                {
                    w.WriteNull("score");
                }

                w.WriteString("recommended", v.Recommended);
                w.WriteString("explanation", v.Explanation);
                w.WriteStartArray("reasons");
                foreach (var reason in v.Reasons ?? [])
                {
                    w.WriteStringValue(reason);
                }

                w.WriteEndArray();
                if (v.DeeperSeconds is { } wait)
                {
                    // DA5 1b: the page is being opened in the sandbox; the extension asks once more after this long
                    w.WriteStartObject("deeper");
                    w.WriteString("state", "running");
                    w.WriteNumber("retry_after_s", wait);
                    w.WriteEndObject();
                }
            },
            "verdict",
            request.Id);
    }

    /// <summary>A core that takes too long is a core failure to report, not a reason to hang up on the browser.</summary>
    private static async Task<T> WithinDeadlineAsync<T>(Func<CancellationToken, Task<T>> ask, T tooLate, CancellationToken ct, TimeSpan? deadline = null)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(deadline ?? CoreDeadline);
        try
        {
            return await ask(limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return tooLate;
        }
    }

    /// <summary>Tell the user (host and state only) that a page was stopped. A failure here never costs the reply.</summary>
    private void Announce(string url, string state)
    {
        try
        {
            if (state is "MALICIOUS" or "SUSPICIOUS" && Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                onBadPage?.Invoke(uri.IdnHost, state);
            }
        }
        catch (Exception)
        {
            // a notification problem is not a protection problem
        }
    }

    private async Task<byte[]> OverrideAsync(Request request, CancellationToken ct)
    {
        var result = await WithinDeadlineAsync(
            limit => core.OverrideAsync(request.Url!, request.State, request.Minutes, limit, request.Mistake),
            new OverrideResult(CoreStatus.Unavailable, Detail: CoreClient.Timeout),
            ct).ConfigureAwait(false);
        if (result.Status != CoreStatus.Ok || result.ExpiresAt is not { } expires)
        {
            // the audit record is part of the override: no record, no continue
            return Protocol.Error(request.Id, OverrideNotRecorded);
        }

        return Protocol.Build(w => w.WriteString("expires_at", expires), "override_ok", request.Id);
    }
}
