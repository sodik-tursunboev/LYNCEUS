using System.Diagnostics;
using Lynceus.Ipc;

namespace Lynceus.NativeHost;

/// <summary>
/// The program the browser starts for the extension. It passes validated messages between the
/// browser's stdio and the agent's pipe and nothing else. It never waits long, never crashes on
/// bad input, and exits when the browser closes its end. When the agent is not there it answers
/// at once with "agent_unavailable", which the extension shows as "not protected". Several requests
/// are under way at once, so answers may come in another order; each carries its request's id.
/// </summary>
public sealed class Bridge(IReadOnlyList<string> allowedOrigins, Func<CancellationToken, Task<Stream?>> connect) : IAsyncDisposable
{
    internal static readonly TimeSpan AgentReplyDeadline = TimeSpan.FromSeconds(8);
    internal static readonly TimeSpan RetryGap = TimeSpan.FromSeconds(1);

    private readonly SemaphoreSlim writing = new(1); // held while an answer goes to the browser
    private readonly SemaphoreSlim connecting = new(1); // guards agent and retryAt
    private AgentLink? agent;
    private long retryAt;

    /// <summary>Returns the process exit code: 0 for a normal end, otherwise a reason.</summary>
    public async Task<int> RunAsync(string? origin, Stream stdin, Stream stdout, CancellationToken ct)
    {
        if (origin is null || !allowedOrigins.Contains(origin, StringComparer.Ordinal))
        {
            await TryWriteAsync(stdout, Protocol.Error(null, Protocol.OriginRefused), ct).ConfigureAwait(false);
            return 3;
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var free = new SemaphoreSlim(Protocol.MaxParallel);
        var underWay = new List<Task>();
        try
        {
            var exit = 0;
            try
            {
                while (await FrameIO.ReadAsync(stdin, stop.Token).WaitAsync(stop.Token).ConfigureAwait(false) is { } frame)
                {
                    await free.WaitAsync(stop.Token).ConfigureAwait(false);
                    underWay.RemoveAll(t => t.IsCompletedSuccessfully);
                    underWay.Add(AnswerAsync(frame, stdout, free, stop));
                }
            }
            catch (FrameException)
            {
                exit = 4; // a bad length cannot be resynchronised
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // an answer could not be given: what went wrong with it is raised below
            }

            await Task.WhenAll(underWay).ConfigureAwait(false); // the browser closed the port: what it had asked still gets its answer
            return exit;
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
        {
            return 0;
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Lets go of the agent. A run does this itself when it ends.</summary>
    public async ValueTask DisposeAsync()
    {
        if (agent is { } link)
        {
            agent = null;
            await link.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task AnswerAsync(byte[] frame, Stream stdout, SemaphoreSlim free, CancellationTokenSource stop)
    {
        try
        {
            byte[] reply;
            if (!Protocol.TryParse(frame, out var request, out var error))
            {
                reply = Protocol.Error(null, error);
            }
            else if (request!.Type == RequestType.Hello)
            {
                reply = Protocol.Error(request.Id, Protocol.UnknownType); // the handshake is the host's own business
            }
            else
            {
                reply = await ForwardAsync(request.Id!, frame, stop.Token).ConfigureAwait(false);
            }

            await writing.WaitAsync(stop.Token).ConfigureAwait(false); // one answer at a time, whole
            try
            {
                await FrameIO.WriteAsync(stdout, reply, stop.Token).ConfigureAwait(false);
            }
            finally
            {
                writing.Release();
            }
        }
        catch
        {
            await stop.CancelAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            free.Release();
        }
    }

    private async Task<byte[]> ForwardAsync(string id, byte[] frame, CancellationToken ct)
    {
        var link = await EnsureAgentAsync(ct).ConfigureAwait(false);
        if (link is null)
        {
            return Protocol.Error(id, Protocol.AgentUnavailable);
        }

        var asked = Stopwatch.GetTimestamp();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(AgentReplyDeadline);
        try
        {
            return await link.AskAsync(id, frame, limit.Token).ConfigureAwait(false) ?? Protocol.Error(id, Protocol.Malformed);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            if (link.LastHeard < asked)
            {
                await DropAgentAsync(link).ConfigureAwait(false); // not one answer in all that time: it hangs, a new connection may not
            }

            return Protocol.Error(id, Protocol.AgentTimeout);
        }
        catch (Exception e) when (e is IOException or FrameException or ObjectDisposedException)
        {
            await DropAgentAsync(link).ConfigureAwait(false);
            return Protocol.Error(id, Protocol.AgentUnavailable);
        }
    }

    private async Task<AgentLink?> EnsureAgentAsync(CancellationToken ct)
    {
        await connecting.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (agent is { Closed: false })
            {
                return agent;
            }

            await DisposeAsync().ConfigureAwait(false);
            if (Stopwatch.GetTimestamp() < retryAt)
            {
                return null; // it just failed; answer at once rather than wait again
            }

            if (await connect(ct).ConfigureAwait(false) is { } stream)
            {
                agent = new AgentLink(stream);
            }
            else
            {
                NotBeforeGap();
            }

            return agent;
        }
        finally
        {
            connecting.Release();
        }
    }

    /// <summary>Several requests can fail on one connection: only the one in use is dropped, never its successor.</summary>
    private async Task DropAgentAsync(AgentLink link)
    {
        await connecting.WaitAsync().ConfigureAwait(false);
        try
        {
            if (ReferenceEquals(agent, link))
            {
                NotBeforeGap();
                await DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            connecting.Release();
        }
    }

    private void NotBeforeGap() => retryAt = Stopwatch.GetTimestamp() + (long)(RetryGap.TotalSeconds * Stopwatch.Frequency);

    private static async Task TryWriteAsync(Stream stdout, byte[] frame, CancellationToken ct)
    {
        try
        {
            await FrameIO.WriteAsync(stdout, frame, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // the browser is already gone
        }
    }
}
