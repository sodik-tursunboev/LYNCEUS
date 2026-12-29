using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Lynceus.Ipc;
using Lynceus.NativeHost;

namespace Lynceus.Agent.Tests;

/// <summary>Several tabs ask at once: from the browser through the native host and the agent to the core, one slow check holds up no other.</summary>
public sealed class ReviewParallelTests
{
    /// <summary>A core that answers a URL holding "bad" with MALICIOUS, anything else with BENIGN, each when the test lets it.</summary>
    private sealed class GatedCore(Func<string, Task> gate) : HttpMessageHandler
    {
        private int now;

        public ConcurrentBag<int> AtOnce { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = await request.Content!.ReadAsStringAsync(cancellationToken);
            AtOnce.Add(Interlocked.Increment(ref now));
            try
            {
                await gate(body).WaitAsync(cancellationToken);
            }
            finally
            {
                Interlocked.Decrement(ref now);
            }

            return FakeCore.Json(FakeCore.Verdict(body.Contains("bad", StringComparison.Ordinal) ? "MALICIOUS" : "BENIGN"));
        }
    }

    /// <summary>Both ends of a pipe, as the browser's port or as the way to an agent the test plays itself.</summary>
    private static async Task<(NamedPipeServerStream Theirs, NamedPipeClientStream Ours)> PairAsync()
    {
        var name = "lynceus-test-" + Guid.NewGuid().ToString("N");
        var theirs = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var ours = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await Task.WhenAll(theirs.WaitForConnectionAsync(), ours.ConnectAsync(5000));
        return (theirs, ours);
    }

    private static Task Send(Stream stream, string json) => FrameIO.WriteAsync(stream, Encoding.UTF8.GetBytes(json), CancellationToken.None);

    private static Task Check(Stream browser, string id, string url) =>
        Send(browser, $$"""{"v":1,"type":"check_url","id":"{{id}}","url":"{{url}}"}""");

    private static async Task<JsonElement> Next(Stream stream, int seconds = 3)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        var frame = await FrameIO.ReadAsync(stream, limit.Token);
        Assert.NotNull(frame);
        return JsonDocument.Parse(frame).RootElement.Clone();
    }

    private static string Id(JsonElement reply) => reply.GetProperty("id").GetString()!;

    /// <summary>The browser's end of a real native host in front of a real agent with this core.</summary>
    private sealed class Chain : IAsyncDisposable
    {
        private readonly CancellationTokenSource stop = new();
        private readonly Task agent;
        private readonly Task<int> host;

        private Chain(Task agent, Task<int> host, Stream browser, CancellationTokenSource stop) => (this.agent, this.host, Browser, this.stop) = (agent, host, browser, stop);

        public Stream Browser { get; }

        public static async Task<Chain> StartAsync(HttpMessageHandler core, ListLogger? log = null, Func<PipelineStats>? stats = null)
        {
            var client = new CoreClient(new HttpClient(core) { BaseAddress = new Uri("http://127.0.0.1:8765") }, () => "t0k", verifyCore: false);
            var name = "lynceus-test-" + Guid.NewGuid().ToString("N");
            var stop = new CancellationTokenSource();
            var agent = new PipeServer(name, AgentRig.Secret, new RequestHandler(client, stats ?? (() => new PipelineStats(0, 5, 0, 0, 0, 0, 0, 0, 2, 0))), log ?? new ListLogger()).RunAsync(stop.Token);
            var bridge = new Bridge([Endpoints.ExtensionOrigin], async ct =>
            {
                Stream? stream = null;
                for (var i = 0; i < 20 && stream is null; i++)
                {
                    stream = await Connector.ConnectAsync(name, AgentRig.Secret, ct);
                }

                return stream;
            });
            var (port, browser) = await PairAsync();
            return new Chain(agent, bridge.RunAsync(Endpoints.ExtensionOrigin, port, port, CancellationToken.None), browser, stop);
        }

        public async ValueTask DisposeAsync()
        {
            await Browser.DisposeAsync();
            Assert.Equal(0, await host.WaitAsync(TimeSpan.FromSeconds(10)));
            await stop.CancelAsync();
            await agent;
        }
    }

    [Fact]
    public async Task One_slow_check_does_not_hold_up_the_other_tabs_and_gets_its_own_answer()
    {
        var release = new TaskCompletionSource();
        await using var chain = await Chain.StartAsync(new GatedCore(url => url.Contains("slow", StringComparison.Ordinal) ? release.Task : Task.CompletedTask));
        await Check(chain.Browser, "slow", "https://slow.test/bad");
        await Check(chain.Browser, "t1", "https://quick.test/1");
        await Check(chain.Browser, "t2", "https://quick.test/2");
        var early = new[] { await Next(chain.Browser), await Next(chain.Browser) };
        Assert.Equal(["t1", "t2"], early.Select(Id).Order());
        Assert.All(early, r => Assert.Equal("BENIGN", r.GetProperty("state").GetString()));
        release.SetResult();
        var last = await Next(chain.Browser);
        Assert.Equal(("slow", "MALICIOUS"), (Id(last), last.GetProperty("state").GetString()));
    }

    [Fact]
    public async Task Many_answers_at_once_stay_whole_carry_their_own_id_and_the_core_is_not_flooded()
    {
        const int asked = 200;
        var core = new GatedCore(_ => Task.Delay(Random.Shared.Next(0, 6)));
        await using var chain = await Chain.StartAsync(core);
        var asking = Task.Run(async () =>
        {
            for (var i = 0; i < asked; i++)
            {
                await Check(chain.Browser, "n" + i, $"https://x.test/{(i % 3 == 0 ? "bad" : "fine")}/{i}");
            }
        });
        var answers = new Dictionary<string, string>();
        for (var i = 0; i < asked; i++)
        {
            var reply = await Next(chain.Browser, 10);
            answers.Add(Id(reply), reply.GetProperty("state").GetString()!); // twice the same id throws
        }

        await asking;
        Assert.All(Enumerable.Range(0, asked), i => Assert.Equal(i % 3 == 0 ? "MALICIOUS" : "BENIGN", answers["n" + i]));
        Assert.InRange(core.AtOnce.Max(), 2, Protocol.MaxParallel);
    }

    [Fact]
    public async Task What_was_asked_before_the_browser_closed_is_still_finished_and_the_host_ends()
    {
        using var rig = new AgentRig();
        var input = new MemoryStream();
        for (var i = 0; i < 20; i++)
        {
            await Check(input, "n" + i, "https://x.test/" + i);
        }

        input.Position = 0;
        var output = new MemoryStream();
        Assert.Equal(0, await new Bridge([Endpoints.ExtensionOrigin], rig.ConnectAsync).RunAsync(Endpoints.ExtensionOrigin, input, output, CancellationToken.None));
        output.Position = 0;
        var ids = new List<string>();
        while (await FrameIO.ReadAsync(output, CancellationToken.None) is { } frame)
        {
            ids.Add(Protocol.ReplyId(frame)!);
        }

        Assert.Equal(Enumerable.Range(0, 20).Select(i => "n" + i).Order(), ids.Order());
    }

    [Fact]
    public async Task One_request_the_agent_never_answers_costs_only_itself_and_the_connection_stays()
    {
        var (agent, toAgent) = await PairAsync();
        var (port, browser) = await PairAsync();
        var connects = 0;
        var host = new Bridge([Endpoints.ExtensionOrigin], _ => Task.FromResult<Stream?>(++connects == 1 ? toAgent : null))
            .RunAsync(Endpoints.ExtensionOrigin, port, port, CancellationToken.None);
        await Send(browser, """{"v":1,"type":"status","id":"lost"}""");
        Assert.Equal("lost", Id(await Next(agent)));
        await Send(browser, """{"v":1,"type":"status","id":"a"}""");
        Assert.Equal("a", Id(await Next(agent)));
        await Send(agent, """{"v":1,"type":"status","id":"never-asked"}""");
        await Send(agent, """{"v":1,"type":"status","id":"a"}""");
        Assert.Equal("a", Id(await Next(browser))); // and the answer to nothing was dropped

        var late = await Next(browser, 12);
        Assert.Equal(("lost", "agent_timeout"), (Id(late), late.GetProperty("error").GetString()));
        await Send(browser, """{"v":1,"type":"status","id":"b"}""");
        Assert.Equal("b", Id(await Next(agent)));
        await Send(agent, """{"v":1,"type":"status","id":"b"}""");
        Assert.Equal("status", (await Next(browser)).GetProperty("type").GetString());
        Assert.Equal(1, connects);
        await browser.DisposeAsync();
        Assert.Equal(0, await host);
        await agent.DisposeAsync();
    }

    [Fact]
    public async Task When_the_agent_goes_away_every_request_under_way_is_told_and_an_id_is_never_used_twice_at_once()
    {
        var (agent, toAgent) = await PairAsync();
        var (port, browser) = await PairAsync();
        var used = false;
        var host = new Bridge([Endpoints.ExtensionOrigin], _ =>
        {
            var stream = used ? null : toAgent;
            used = true;
            return Task.FromResult<Stream?>(stream);
        }).RunAsync(Endpoints.ExtensionOrigin, port, port, CancellationToken.None);
        foreach (var id in new[] { "a", "b", "a" })
        {
            await Send(browser, $$"""{"v":1,"type":"status","id":"{{id}}"}""");
        }

        var twice = await Next(browser);
        Assert.Equal(("a", "malformed"), (Id(twice), twice.GetProperty("error").GetString()));
        await agent.DisposeAsync();
        var rest = new[] { await Next(browser), await Next(browser) };
        Assert.Equal(["a", "b"], rest.Select(Id).Order());
        Assert.All(rest, r => Assert.Equal("agent_unavailable", r.GetProperty("error").GetString()));
        await browser.DisposeAsync();
        Assert.Equal(0, await host);
    }

    [Fact]
    public async Task A_request_that_breaks_the_agent_ends_that_connection_and_is_logged()
    {
        var log = new ListLogger();
        await using var chain = await Chain.StartAsync(new GatedCore(_ => Task.CompletedTask), log, () => throw new NotSupportedException());
        await Send(chain.Browser, """{"v":1,"type":"status","id":"a"}""");
        Assert.Equal("agent_unavailable", (await Next(chain.Browser)).GetProperty("error").GetString());
        await Wait.Until(() => log.Messages.Any(m => m.Contains("NotSupportedException", StringComparison.Ordinal)), "the log line");
    }
}
