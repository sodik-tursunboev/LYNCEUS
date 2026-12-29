using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Lynceus.Ipc;
using Lynceus.NativeHost;

namespace Lynceus.Agent.Tests;

/// <summary>Deep review of what the agent answers the browser and what it does with your decisions.</summary>
public sealed class ReviewResponseTests
{
    /// <summary>A core that takes a request and never answers it.</summary>
    private sealed class SilentCore : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new UnreachableException();
        }
    }

    [Theory]
    [InlineData("""{"v":1,"type":"check_url","id":"u1","url":"https://slow.test/"}""", "core_unavailable")]
    [InlineData("""{"v":1,"type":"override","id":"u1","url":"https://slow.test/"}""", "override_not_recorded")]
    public async Task A_core_that_is_too_slow_is_reported_and_the_browser_keeps_its_connection(string ask, string code)
    {
        var client = new CoreClient(new HttpClient(new SilentCore()) { BaseAddress = new Uri("http://127.0.0.1:8765") }, () => "t0k", verifyCore: false);
        var name = "lynceus-test-" + Guid.NewGuid().ToString("N");
        using var stop = new CancellationTokenSource();
        var run = new PipeServer(name, AgentRig.Secret, new RequestHandler(client, () => new PipelineStats(0, 5, 0, 0, 0, 0, 0, 0, 2, 0)), new ListLogger()).RunAsync(stop.Token);
        Stream? browser = null;
        for (var i = 0; i < 20 && browser is null; i++)
        {
            browser = await Connector.ConnectAsync(name, AgentRig.Secret, CancellationToken.None);
        }

        Assert.NotNull(browser);
        await using var _ = browser;
        async Task<JsonElement> Ask(string json)
        {
            await FrameIO.WriteAsync(browser, Encoding.UTF8.GetBytes(json), CancellationToken.None);
            using var limit = new CancellationTokenSource(RequestHandler.CoreDeadline + TimeSpan.FromSeconds(6));
            var frame = await FrameIO.ReadAsync(browser, limit.Token);
            Assert.NotNull(frame); // null: the agent hung up
            return JsonDocument.Parse(frame).RootElement.Clone();
        }

        Assert.Equal(code, (await Ask(ask)).GetProperty("error").GetString());
        Assert.Equal("status", (await Ask("""{"v":1,"type":"status","id":"s"}""")).GetProperty("type").GetString());
        await stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task A_hundred_undecided_files_do_not_hide_an_older_one_you_approved()
    {
        using var dir = new TestDir();
        var path = Path.Combine(dir.Sub("downloads"), "bad.exe");
        await File.WriteAllBytesAsync(path, Encoding.ASCII.GetBytes("MZ dangerous"));
        var sha = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(path))).ToLowerInvariant();
        var approved = Guid.NewGuid();
        var newestFirst = Enumerable.Range(0, 150).Select(_ => (Id: Guid.NewGuid(), State: "PENDING")).Append((Id: approved, State: "APPROVED")).ToList();
        var fake = new FakeCore();
        fake.Respond = s =>
        {
            if (s.Path != "/v1/actions")
            {
                return FakeCore.Json("{}");
            }

            var wanted = Uri.UnescapeDataString(s.Query.Split("state=")[1]).Split(',');
            return FakeCore.Json(JsonSerializer.Serialize(newestFirst.Where(a => wanted.Contains(a.State)).Take(100) // as the core does
                .Select(a => new { id = a.Id, kind = "FILE_QUARANTINE", state = a.State, file_ref = new string('a', 32), sha256 = sha })));
        };
        var flagged = new FlaggedStore(Path.Combine(dir.Path, "flagged.json"));
        flagged.Add(approved, path, sha, 12, File.GetLastWriteTimeUtc(path).Ticks);
        var client = new CoreClient(new HttpClient(fake) { BaseAddress = new Uri("http://127.0.0.1:8765") }, () => "t", verifyCore: false);
        var runner = new ActionRunner(client, flagged, new QuarantineStore(Path.Combine(dir.Path, "quarantine")), "ask", _ => { }, (_, _, _) => { }, new ListLogger());
        await runner.PollOnceAsync(CancellationToken.None);
        Assert.False(File.Exists(path), "the approved file was never moved");
    }
}
