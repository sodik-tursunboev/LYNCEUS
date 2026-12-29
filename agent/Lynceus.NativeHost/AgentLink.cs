using System.Collections.Concurrent;
using System.Diagnostics;
using Lynceus.Ipc;

namespace Lynceus.NativeHost;

/// <summary>One connection to the agent, shared by every request under way: its answers come in any order and are told apart by id.</summary>
internal sealed class AgentLink : IAsyncDisposable
{
    private readonly Stream stream;
    private readonly ConcurrentDictionary<string, TaskCompletionSource<byte[]>> waiting = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim writing = new(1);
    private readonly CancellationTokenSource stop = new();
    private volatile bool closed;
    private long lastHeard;

    public AgentLink(Stream stream)
    {
        this.stream = stream;
        _ = ListenAsync(stop.Token);
    }

    /// <summary>The agent went away, or a message to it was cut short: nothing more can be asked here.</summary>
    public bool Closed => closed;

    /// <summary>When the last answer came (a <see cref="Stopwatch"/> time stamp), 0 for never.</summary>
    public long LastHeard => Interlocked.Read(ref lastHeard);

    /// <summary>The agent's answer to this request; null, and nothing sent, if a request with that id is still under way.</summary>
    public async Task<byte[]?> AskAsync(string id, byte[] frame, CancellationToken ct)
    {
        var answer = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!waiting.TryAdd(id, answer))
        {
            return null;
        }

        try
        {
            await writing.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (closed)
                {
                    throw new IOException("the agent closed the pipe");
                }

                await FrameIO.WriteAsync(stream, frame, ct).ConfigureAwait(false);
            }
            catch
            {
                closed = true; // half a message may be on its way: nothing can follow it
                throw;
            }
            finally
            {
                writing.Release();
            }

            return await answer.Task.WaitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            waiting.TryRemove(KeyValuePair.Create(id, answer));
        }
    }

    public async ValueTask DisposeAsync()
    {
        closed = true;
        await stop.CancelAsync().ConfigureAwait(false);
        await stream.DisposeAsync().ConfigureAwait(false);
    }

    private async Task ListenAsync(CancellationToken ct)
    {
        try
        {
            while (await FrameIO.ReadAsync(stream, ct).ConfigureAwait(false) is { } reply)
            {
                Interlocked.Exchange(ref lastHeard, Stopwatch.GetTimestamp());
                if (Protocol.ReplyId(reply) is { } id && waiting.TryRemove(id, out var answer))
                {
                    answer.TrySetResult(reply); // one nobody waits for any more is dropped
                }
            }
        }
        catch (Exception)
        {
            // whatever ended it, the connection is of no more use
        }

        closed = true;
        foreach (var answer in waiting.Values)
        {
            answer.TrySetException(new IOException("the agent closed the pipe"));
        }
    }
}
