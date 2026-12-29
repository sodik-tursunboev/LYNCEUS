using System.Diagnostics;
using System.Text.Json;
using Lynceus.Ipc;

namespace Lynceus.Agent.Tests;

/// <summary>The status the popup shows: an agent that runs is not yet protection, its core has to answer too.</summary>
public sealed class ReviewStatusTests
{
    private const string Token = "status-token-0123456789"; // pragma: allowlist secret

    private static async Task<JsonElement> StatusAsync(CoreClient core)
    {
        var handler = new RequestHandler(core, () => new PipelineStats(0, 5, 0, 0, 0, 0, 0, 0, 2, 0));
        var clock = Stopwatch.StartNew();
        var reply = await handler.HandleAsync(new Request(RequestType.Status, "s1", null, null, 15, null), CancellationToken.None);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(3), "the extension waits three seconds: " + clock.Elapsed);
        var status = JsonDocument.Parse(reply).RootElement.Clone();
        // what every extension so far reads, as it has always been
        Assert.Equal(
            ("status", "s1", "ok", 5, 2),
            (status.GetProperty("type").GetString(), status.GetProperty("id").GetString(), status.GetProperty("agent").GetString(), status.GetProperty("judged").GetInt32(), status.GetProperty("waiting").GetInt32()));
        return status;
    }

    private static string? CoreIn(JsonElement status) => status.GetProperty("core").GetString();

    [Fact]
    public async Task The_status_says_that_the_core_is_down_from_the_moment_it_stops_until_it_is_back()
    {
        string? Answer(string head) => head.StartsWith("GET /health?", StringComparison.Ordinal) ? PortProgram.Proof(Token, head) : FakeCore.Verdict("BENIGN");
        var program = new PortProgram(0, Answer);
        var port = program.Port;
        using var http = CoreHttp.Create(new Uri($"http://127.0.0.1:{port}"), TimeSpan.FromSeconds(5), () => Token);
        var core = new CoreClient(http, () => Token);
        Assert.Equal(CoreStatus.Ok, (await core.CheckUrlAsync("https://x.test/", CancellationToken.None)).Status);
        Assert.Equal("up", CoreIn(await StatusAsync(core)));

        await program.DisposeAsync();
        Assert.Equal("down", CoreIn(await StatusAsync(core))); // it proved itself a moment ago, which says nothing about now

        await using (var other = new PortProgram(port, _ => """{"status":"ok"}"""))
        {
            Assert.Equal("down", CoreIn(await StatusAsync(core))); // something answers there, and it is not the core
            Assert.DoesNotContain(other.Heads, h => h.Contains(Token, StringComparison.Ordinal));
        }

        await using var back = new PortProgram(port, Answer);
        Assert.Equal("up", CoreIn(await StatusAsync(core)));
        Assert.DoesNotContain(back.Heads, h => h.Contains(Token, StringComparison.Ordinal)); // a status sends nothing secret
    }

    [Fact]
    public async Task A_core_that_takes_too_long_is_down_and_the_status_still_comes_in_time()
    {
        var silent = new HttpClient(new Never()) { BaseAddress = new Uri("http://127.0.0.1:8765") };
        Assert.Equal("down", CoreIn(await StatusAsync(new CoreClient(silent, () => Token))));
    }

    private sealed class Never : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new UnreachableException();
        }
    }
}
