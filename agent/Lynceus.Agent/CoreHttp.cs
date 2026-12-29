using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Lynceus.Agent;

/// <summary>
/// The HTTP client for the local core. It can only reach this machine: the URL is checked, the
/// address every connection resolves to is checked again, there is no proxy and no redirect, so
/// neither a file nor the bearer token can be sent anywhere else. With a token, every new connection also has
/// to prove that the core is at the other end before anything is sent on it: the core may have stopped since the
/// last request, and any local program can take its port.
/// </summary>
public static class CoreHttp
{
    public static bool IsLoopbackUrl(Uri uri)
    {
        if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttp || uri.UserInfo.Length > 0)
        {
            return false;
        }

        var host = uri.DnsSafeHost;
        return host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));
    }

    private static readonly TimeSpan ConnectLimit = TimeSpan.FromSeconds(2);

    public static HttpClient Create(Uri baseAddress, TimeSpan timeout, Func<string?>? token = null)
    {
        if (!IsLoopbackUrl(baseAddress))
        {
            throw new ArgumentException("the core address must be on this machine", nameof(baseAddress));
        }

        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(10), // the proof included: a busy core may take a moment to answer
            ConnectCallback = async (context, ct) =>
            {
                var stream = await ConnectAsync(context, ct).ConfigureAwait(false);
                if (token?.Invoke() is not { Length: > 0 } secret)
                {
                    return stream; // nothing secret will be sent
                }

                try
                {
                    return await ProvesItIsTheCoreAsync(stream, baseAddress.Authority, secret, ct).ConfigureAwait(false)
                        ? stream
                        : throw new HttpRequestException("the program on the core's port did not prove that it is the core");
                }
                catch
                {
                    await stream.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            },
        };
        return new HttpClient(handler, disposeHandler: true) { BaseAddress = baseAddress, Timeout = timeout };
    }

    /// <summary>A fresh question for the core: 32 hexadecimal digits.</summary>
    internal static string NewNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    /// <summary>True when the body of GET /health?nonce=... carries HMAC-SHA256(token, nonce): only a program that knows the token can write it.</summary>
    internal static bool IsProof(ReadOnlyMemory<byte> body, string secret, string nonce)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("proof", out var proof)
                && proof.ValueKind == JsonValueKind.String
                && CryptographicOperations.FixedTimeEquals(
                    HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.ASCII.GetBytes(nonce)),
                    Convert.FromHexString(proof.GetString()!));
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>
    /// Asks for the proof on this very connection, before the HTTP client gets it. The answer must be one complete,
    /// small 200 with a Content-Length (what the core sends), so nothing is left over for the first real request.
    /// </summary>
    private static async Task<bool> ProvesItIsTheCoreAsync(Stream stream, string authority, string secret, CancellationToken ct)
    {
        var nonce = NewNonce();
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET /health?nonce={nonce} HTTP/1.1\r\nHost: {authority}\r\n\r\n"), ct).ConfigureAwait(false);
        var buffer = new byte[4096];
        var total = 0;
        int read;
        while (total < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(total), ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            var end = buffer.AsSpan(0, total).IndexOf("\r\n\r\n"u8);
            if (end < 0)
            {
                continue;
            }

            var lines = Encoding.ASCII.GetString(buffer, 0, end).Split("\r\n");
            var length = lines.Skip(1).Where(l => l.StartsWith("content-length:", StringComparison.OrdinalIgnoreCase)).Select(l => l[15..].Trim()).SingleOrDefault();
            if (!lines[0].StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal) || !int.TryParse(length, NumberStyles.None, CultureInfo.InvariantCulture, out var size) || size > buffer.Length)
            {
                return false;
            }

            var have = total - (end + 4);
            if (have >= size)
            {
                return have == size && IsProof(buffer.AsMemory(end + 4, size), secret, nonce);
            }
        }

        return false;
    }

    internal static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct).ConfigureAwait(false);
        if (addresses.Length == 0 || addresses.Any(a => !IPAddress.IsLoopback(a)))
        {
            throw new HttpRequestException("the core address is not on this machine: " + string.Join(",", addresses.Select(a => a.ToString())));
        }

        return await ConnectAnyAsync(addresses, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
    }

    /// <summary>"localhost" is 127.0.0.1 and ::1, and the core listens on one of them: IPv4 (the default) first, then the other.</summary>
    internal static async Task<Stream> ConnectAnyAsync(IReadOnlyList<IPAddress> addresses, int port, CancellationToken ct)
    {
        SocketException? refused = null;
        foreach (var address in addresses.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1))
        {
            Socket? socket = null;
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(ConnectLimit);
            try
            {
                socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(new IPEndPoint(address, port), limit.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException e)
            {
                socket?.Dispose();
                refused = e;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                socket?.Dispose(); // Windows asks a closed port again for two seconds before it says so: on to the next address
                refused = new SocketException((int)SocketError.TimedOut);
            }
            catch
            {
                socket?.Dispose();
                throw;
            }
        }

        throw refused ?? new SocketException((int)SocketError.HostNotFound);
    }
}
