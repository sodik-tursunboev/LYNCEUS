using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Lynceus.Agent.Tests;

/// <summary>A program on a real port that speaks just enough HTTP/1.1, records every byte it was sent and can go away.</summary>
public sealed class PortProgram : IAsyncDisposable
{
    private readonly TcpListener listener;
    private readonly ConcurrentBag<TcpClient> clients = [];
    private readonly Func<string, string?> answer;

    /// <param name="answer">The body for a request head, or null to cut the connection half-way through an answer.</param>
    public PortProgram(int port, Func<string, string?> answer)
    {
        this.answer = answer;
        listener = new TcpListener(IPAddress.Loopback, port);
        listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _ = AcceptAsync();
    }

    public int Port { get; }

    public ConcurrentQueue<string> Heads { get; } = new();

    public static string Proof(string token, string head)
    {
        var nonce = head.Split("nonce=")[1].Split(' ')[0];
        return $$"""{"status":"ok","proof":"{{Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(token), Encoding.ASCII.GetBytes(nonce))).ToLowerInvariant()}}"}""";
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var client = await listener.AcceptTcpClientAsync();
                clients.Add(client);
                _ = ServeAsync(client);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // stopped
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        try
        {
            var stream = client.GetStream();
            var text = new StringBuilder();
            var buffer = new byte[4096];
            while (true)
            {
                int end;
                while ((end = text.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal)) < 0)
                {
                    var read = await stream.ReadAsync(buffer);
                    if (read == 0)
                    {
                        return;
                    }

                    text.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }

                var head = text.ToString()[..end];
                Heads.Enqueue(head);
                var length = head.Split("\r\n").Where(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)).Select(l => int.Parse(l[15..], System.Globalization.CultureInfo.InvariantCulture)).FirstOrDefault();
                while (text.Length < end + 4 + length)
                {
                    text.Append(Encoding.ASCII.GetString(buffer, 0, await stream.ReadAsync(buffer)));
                }

                text.Remove(0, end + 4 + length);
                var body = answer(head);
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {body?.Length ?? 500}\r\n\r\n{body ?? "{"}"));
                if (body is null)
                {
                    client.Close();
                    return;
                }
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // the other side left
        }
    }

    public ValueTask DisposeAsync()
    {
        listener.Stop();
        foreach (var client in clients)
        {
            client.Client?.Close(0); // a dead process: the connection is reset
            client.Dispose();
        }

        return ValueTask.CompletedTask;
    }
}

/// <summary>Deep review of the agent's side of the core connection, over real sockets.</summary>
public class ReviewCoreTests
{
    private const string Token = "a-long-enough-token-for-the-handshake";

    private static string Core(string head) => head.Contains("/health", StringComparison.Ordinal) ? PortProgram.Proof(Token, head) : FakeCore.Suspicious;

    private static HttpClient Http(int port) => CoreHttp.Create(new Uri($"http://127.0.0.1:{port}"), TimeSpan.FromSeconds(5), () => Token);

    [Fact]
    public async Task A_program_that_takes_the_port_right_after_the_core_stopped_gets_neither_the_token_nor_a_url()
    {
        var core = new PortProgram(0, Core);
        using var http = Http(core.Port);
        var client = new CoreClient(http, () => Token);
        Assert.Equal(CoreStatus.Ok, (await client.CheckUrlAsync("https://first.test/", CancellationToken.None)).Status);
        Assert.Equal(CoreStatus.Ok, (await client.CheckUrlAsync("https://second.test/", CancellationToken.None)).Status);
        Assert.Contains(core.Heads, h => h.Contains("Bearer " + Token, StringComparison.Ordinal)); // the real core does get it
        await core.DisposeAsync();

        // within the half minute for which the last proof is still trusted
        await using var impostor = new PortProgram(core.Port, _ => FakeCore.Verdict("BENIGN"));
        for (var i = 0; i < 3; i++)
        {
            var result = await client.CheckUrlAsync("https://private-bank.test/SECRET", CancellationToken.None);
            Assert.Equal(CoreStatus.Unavailable, result.Status);
        }

        Assert.NotEmpty(impostor.Heads); // it was asked to prove itself
        Assert.All(impostor.Heads, h =>
        {
            Assert.StartsWith("GET /health?nonce=", h, StringComparison.Ordinal);
            Assert.DoesNotContain("Authorization", h, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public async Task When_the_core_itself_comes_back_the_agent_carries_on()
    {
        var core = new PortProgram(0, Core);
        using var http = Http(core.Port);
        var client = new CoreClient(http, () => Token);
        Assert.Equal(CoreStatus.Ok, (await client.CheckUrlAsync("https://first.test/", CancellationToken.None)).Status);
        await core.DisposeAsync();
        await using var again = new PortProgram(core.Port, Core);
        await client.CheckUrlAsync("https://second.test/", CancellationToken.None); // may notice the dead connection
        Assert.Equal(CoreStatus.Ok, (await client.CheckUrlAsync("https://third.test/", CancellationToken.None)).Status);
    }

    [Fact]
    public async Task An_answer_cut_half_way_is_a_core_failure_on_that_request_not_an_exception()
    {
        await using var core = new PortProgram(0, h => h.Contains("/health", StringComparison.Ordinal) ? Core(h) : null);
        using var http = Http(core.Port);
        var client = new CoreClient(http, () => Token);
        var result = await client.CheckUrlAsync("https://x.test/", CancellationToken.None);
        Assert.Equal((CoreStatus.Unavailable, true), (result.Status, result.FailedOnRequest));
        Assert.Equal(CoreStatus.Unavailable, (await client.ListActionsAsync("PENDING", CancellationToken.None)).Status);
    }

    [Fact]
    public async Task Nobody_listening_is_not_held_against_the_request()
    {
        var gone = new PortProgram(0, Core);
        await gone.DisposeAsync();
        using var http = Http(gone.Port);
        var result = await new CoreClient(http, () => Token).CheckUrlAsync("https://x.test/", CancellationToken.None);
        Assert.Equal((CoreStatus.Unavailable, false), (result.Status, result.FailedOnRequest));
    }

    [Fact]
    public async Task A_core_on_one_loopback_address_is_reached_when_localhost_names_the_other_one_first()
    {
        await using var core = new PortProgram(0, Core);
        await using var stream = await CoreHttp.ConnectAnyAsync([IPAddress.IPv6Loopback, IPAddress.Loopback], core.Port, CancellationToken.None);
        Assert.True(stream.CanWrite);
        await using var same = await CoreHttp.ConnectAnyAsync([IPAddress.Parse("127.0.0.9"), IPAddress.Loopback], core.Port, CancellationToken.None);
        Assert.True(same.CanWrite); // the first address refused, the second answered
    }
}
