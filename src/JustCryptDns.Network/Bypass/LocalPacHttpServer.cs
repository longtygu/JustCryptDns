using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Text;
using JustCryptDns.Core.Network;
using Microsoft.Extensions.Logging;

namespace JustCryptDns.Network.Bypass;

/// <summary>
/// Lightweight pure-<see cref="TcpListener"/> HTTP server serving <c>/proxy.pac</c> on localhost without requiring HttpListener URLACL.
/// </summary>
public sealed class LocalPacHttpServer : IAsyncDisposable
{
    private const int MaxConcurrentClients = 64;
    private static readonly byte[] NotFoundResponse = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] ForbiddenResponse = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();

    private readonly IPAddress _listenAddress;
    private readonly int _requestedPort;
    private readonly Func<string> _getPacScript;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _clientGate = new(MaxConcurrentClients, MaxConcurrentClients);
    private readonly object _cacheLock = new();

    private TcpListener? _listener;
    private Task? _acceptTask;
    private string? _cachedPacScript;
    private byte[]? _cachedHttpResponse;
    private int _disposed;

    public LocalPacHttpServer(
        IPAddress listenAddress,
        int port,
        Func<string> getPacScript,
        ILogger logger)
    {
        _listenAddress = listenAddress;
        _requestedPort = port;
        _getPacScript = getPacScript;
        _logger = logger;
    }

    public int BoundPort { get; private set; }

    public string PacUrl => $"http://{_listenAddress}:{BoundPort}/proxy.pac";

    public void Start()
    {
        if (_listener is not null)
        {
            return;
        }

        _listener = new TcpListener(_listenAddress, _requestedPort);
        SocketHandleGuard.DisableInheritance(_listener.Server);
        _listener.Start();
        BoundPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptTask = Task.Run(() => AcceptLoopAsync(_cts.Token), _cts.Token);
        _logger.LogDebug("Local PAC HTTP server listening at {Url}", PacUrl);
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener is not null)
        {
            TcpClient? client = null;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                if (!_clientGate.Wait(0, CancellationToken.None))
                {
                    client.Dispose();
                    continue;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        await HandleRequestAsync(client, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        try { _clientGate.Release(); } catch (ObjectDisposedException) { }
                    }
                }, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                client?.Dispose();
                break;
            }
            catch (ObjectDisposedException)
            {
                client?.Dispose();
                break;
            }
            catch (SocketException ex)
            {
                client?.Dispose();
                if (!ct.IsCancellationRequested)
                {
                    _logger.LogDebug(ex, "PAC accept loop socket error.");
                }
            }
        }
    }

    private async Task HandleRequestAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                using var stream = client.GetStream();
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readCts.CancelAfter(2000);

                var buffer = ArrayPool<byte>.Shared.Rent(2048);
                string headerText;
                try
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(0, 2048), readCts.Token).ConfigureAwait(false);
                    if (read <= 0)
                    {
                        return;
                    }

                    headerText = Encoding.ASCII.GetString(buffer, 0, Math.Min(read, 1024));
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }

                var lines = headerText.Split(["\r\n", "\n"], StringSplitOptions.None);
                var requestLine = lines.Length > 0 ? lines[0].Trim() : string.Empty;
                var hostLine = lines.Skip(1).FirstOrDefault(l => l.StartsWith("Host:", StringComparison.OrdinalIgnoreCase));
                var hostValue = hostLine is not null ? hostLine[5..].Trim() : null;

                if (!IsAllowedHostHeader(hostValue, _listenAddress))
                {
                    using var forbidCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    forbidCts.CancelAfter(2000);
                    await stream.WriteAsync(ForbiddenResponse, forbidCts.Token).ConfigureAwait(false);
                    await stream.FlushAsync(forbidCts.Token).ConfigureAwait(false);
                    return;
                }

                var isPacPath = requestLine.StartsWith("GET /proxy.pac", StringComparison.OrdinalIgnoreCase)
                    || requestLine.StartsWith("GET /wpad.dat", StringComparison.OrdinalIgnoreCase)
                    || requestLine.StartsWith("GET / ", StringComparison.OrdinalIgnoreCase);

                byte[] response;
                if (isPacPath)
                {
                    response = GetOrBuildPacHttpResponse();
                }
                else
                {
                    response = NotFoundResponse;
                }

                using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                writeCts.CancelAfter(3000);
                await stream.WriteAsync(response, writeCts.Token).ConfigureAwait(false);
                await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Ignore client abort / malformed PAC request.
            }
        }
    }

    private byte[] GetOrBuildPacHttpResponse()
    {
        var body = _getPacScript();
        lock (_cacheLock)
        {
            if (_cachedHttpResponse is not null && string.Equals(_cachedPacScript, body, StringComparison.Ordinal))
            {
                return _cachedHttpResponse;
            }

            var bodyBytes = Encoding.UTF8.GetBytes(body);
            var header =
                $"HTTP/1.1 200 OK\r\n" +
                $"Content-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\n" +
                $"X-Content-Type-Options: nosniff\r\n" +
                $"Cross-Origin-Resource-Policy: same-origin\r\n" +
                $"Cache-Control: no-cache, no-store, must-revalidate\r\n" +
                $"Content-Length: {bodyBytes.Length}\r\n" +
                $"Connection: close\r\n\r\n";
            var headerBytes = Encoding.ASCII.GetBytes(header);
            var built = new byte[headerBytes.Length + bodyBytes.Length];
            headerBytes.CopyTo(built, 0);
            bodyBytes.CopyTo(built, headerBytes.Length);
            _cachedPacScript = body;
            _cachedHttpResponse = built;
            return built;
        }
    }

    public static bool IsAllowedHostHeader(string? hostHeaderValue, IPAddress listenAddress)
    {
        ArgumentNullException.ThrowIfNull(listenAddress);
        if (string.IsNullOrWhiteSpace(hostHeaderValue))
        {
            return true;
        }

        var trimmed = hostHeaderValue.Trim();
        string hostOnly;
        if (trimmed.StartsWith('['))
        {
            var closeIdx = trimmed.IndexOf(']');
            if (closeIdx <= 1)
            {
                return false;
            }

            hostOnly = trimmed[1..closeIdx];
        }
        else
        {
            var colonIdx = trimmed.IndexOf(':');
            hostOnly = colonIdx > 0 && trimmed.IndexOf(':', colonIdx + 1) < 0
                ? trimmed[..colonIdx]
                : trimmed;
        }

        hostOnly = hostOnly.Trim().TrimEnd('.');
        if (string.Equals(hostOnly, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!IPAddress.TryParse(hostOnly, out var parsed))
        {
            return false;
        }

        var normalized = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;
        return IPAddress.IsLoopback(normalized) || normalized.Equals(listenAddress);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _cts.CancelAsync().ConfigureAwait(false);
        try { _listener?.Stop(); } catch { }
        if (_acceptTask is not null)
        {
            try { await _acceptTask.ConfigureAwait(false); } catch { }
        }

        _clientGate.Dispose();
        _cts.Dispose();
    }
}
