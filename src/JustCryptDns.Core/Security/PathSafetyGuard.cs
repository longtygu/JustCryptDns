using System.Net;

namespace JustCryptDns.Core.Security;

/// <summary>
/// Centralized security guards for file-system reparse points (symlink/junction attacks),
/// trusted HTTPS download origins, public feed URLs, and forbidden proxy destination IPs.
/// </summary>
public static class PathSafetyGuard
{
    private static readonly string[] TrustedGitHubExactHosts =
    [
        "github.com",
        "api.github.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
    ];

    /// <summary>
    /// Returns <c>true</c> if <paramref name="path"/> itself or its immediate parent directory
    /// is a file-system reparse point (NTFS symbolic link, directory junction, or mount point).
    /// </summary>
    public static bool HasReparsePoint(string? path, string? stopAtAncestor = null)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            var fullPath = Path.GetFullPath(path);
            if (IsSinglePathReparsePoint(fullPath))
            {
                return true;
            }

            if (!string.IsNullOrWhiteSpace(stopAtAncestor))
            {
                var normRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(stopAtAncestor));
                var current = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(fullPath));
                var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                while (!string.IsNullOrWhiteSpace(current)
                       && current.StartsWith(normRoot, cmp))
                {
                    if (IsSinglePathReparsePoint(current))
                    {
                        return true;
                    }

                    if (string.Equals(Path.TrimEndingDirectorySeparator(current), normRoot, cmp))
                    {
                        break;
                    }

                    current = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(current));
                }

                return false;
            }

            var parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(fullPath));
            return !string.IsNullOrWhiteSpace(parent) && IsSinglePathReparsePoint(parent);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return true;
        }
    }

    private static bool IsSinglePathReparsePoint(string fullPath)
    {
        if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
        {
            return false;
        }

        var attrs = File.GetAttributes(fullPath);
        return (attrs & FileAttributes.ReparsePoint) != 0;
    }

    /// <summary>
    /// Validates that <paramref name="url"/> uses HTTPS (with no embedded credentials) and points to an official GitHub release/asset host.
    /// </summary>
    public static bool IsTrustedGitHubDownloadUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)
            || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        var host = uri.IdnHost.TrimEnd('.');
        foreach (var exact in TrustedGitHubExactHosts)
        {
            if (string.Equals(host, exact, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Validates that an external blocklist or threat-intel feed URL uses HTTPS and cannot target loopback, link-local, or private LAN hosts (SSRF protection).
    /// </summary>
    public static bool IsSafeHttpsPublicFeedUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)
            || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || string.IsNullOrWhiteSpace(uri.IdnHost))
        {
            return false;
        }

        var host = uri.IdnHost.Trim().TrimEnd('.');
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase)
            || !host.Contains('.', StringComparison.Ordinal))
        {
            return false;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            var normalized = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
            if (CidrNetwork.IsLanOrLocal(normalized))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Returns <c>true</c> for loopback (<c>127.0.0.0/8</c>, <c>::1</c>), unspecified (<c>0.0.0.0/8</c>, <c>::</c>),
    /// and link-local / cloud metadata (<c>169.254.0.0/16</c>, <c>fe80::/10</c>) addresses that a browser-facing proxy must never connect to.
    /// </summary>
    public static bool IsForbiddenProxyTargetIp(IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);
        var normalized = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        if (IPAddress.IsLoopback(normalized)
            || normalized.Equals(IPAddress.Any)
            || normalized.Equals(IPAddress.IPv6Any)
            || normalized.IsIPv6LinkLocal)
        {
            return true;
        }

        if (normalized.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            Span<byte> octets = stackalloc byte[4];
            if (normalized.TryWriteBytes(octets, out _))
            {
                // 0.0.0.0/8 ("this" network, routes to localhost on many stacks) or 169.254.0.0/16 (link-local / cloud IMDS)
                if (octets[0] == 0 || (octets[0] == 169 && octets[1] == 254))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
