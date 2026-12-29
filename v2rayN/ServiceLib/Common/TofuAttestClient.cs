using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using ServiceLib.Enums;
using ServiceLib.Manager;
using ServiceLib.Models.Entities;

namespace ServiceLib.Common;

public static class TofuAttestClient
{
    private const string DefaultSni = "microsoft.com";
    private const string WinKeyName = "v2rayN_TOFU_DeviceKey_P256";
    private static readonly Regex ApiPathRx = new(@"(/api/[0-9a-fA-F]{16,64})(?=$|[^0-9a-fA-F])", RegexOptions.Compiled);

    public static int GetAutoDisconnectMinutes()
    {
        try
        {
            var path = Utils.GetConfigPath("tofu_auto_disconnect.txt");
            if (File.Exists(path) && int.TryParse(File.ReadAllText(path).Trim(), out var mins) && mins >= 0)
                return mins;
        }
        catch { }
        return 0;
    }

    public static void SetAutoDisconnectMinutes(int minutes)
    {
        try
        {
            var path = Utils.GetConfigPath("tofu_auto_disconnect.txt");
            File.WriteAllText(path, Math.Max(0, minutes).ToString(), Encoding.UTF8);
        }
        catch { }
    }

    private static string ResolveProfileSni(ProfileItem? node)
    {
        var raw = (node?.Sni ?? string.Empty).Trim();
        if (raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) raw = raw.Substring(8);
        if (raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) raw = raw.Substring(7);
        raw = raw.Split('/')[0].Trim();
        return string.IsNullOrWhiteSpace(raw) ? DefaultSni : raw;
    }

    private static readonly object WatchLock = new();
    private static CancellationTokenSource? _watchCts;
    private static ProfileItem? _activeNode;
    private static Func<bool, string, Task>? _activeUpdateFunc;
    private static bool _netHooked;
    private static DateTime _lastNetTriggerUtc = DateTime.MinValue;

    public static string ExtractTofuPrefix(ProfileItem? node)
    {
        if (node == null) return string.Empty;
        var extra = node.GetProtocolExtra();
        foreach (var candidate in new[] { extra.TofuPath, node.Remarks, node.SpiderX })
        {
            if (string.IsNullOrWhiteSpace(candidate))
                continue;
            var clean = Regex.Replace(candidate.Trim(), @"[^A-Za-z0-9_/-]", "");
            clean = Regex.Replace(clean, @"/+", "/").TrimEnd('/');
            if (clean.StartsWith("/api/", StringComparison.OrdinalIgnoreCase) && clean.Length >= 8)
                return clean;
            var m = ApiPathRx.Match(candidate);
            if (m.Success)
                return m.Groups[1].Value;
        }
        return string.Empty;
    }

    public static async Task<bool> EnsureAttestedAsync(ProfileItem? node, Func<bool, string, Task>? updateFunc)
    {
        StopWatcher();

        if (node == null || string.IsNullOrWhiteSpace(node.Address))
            return true;

        var prefix = ExtractTofuPrefix(node);
        if (string.IsNullOrEmpty(prefix))
            return true;

        var ok = await PerformAttestOnceAsync(node, prefix, updateFunc, silent: false, useTunnel: false);
        if (ok)
            StartWatcher(node, updateFunc);
        return ok;
    }
    
    public static async Task VerifyInsideTunnelAsync(ProfileItem? node, Func<bool, string, Task>? updateFunc)
    {
        if (node == null || string.IsNullOrWhiteSpace(node.Address))
            return;
        var prefix = ExtractTofuPrefix(node);
        if (string.IsNullOrEmpty(prefix))
            return;
        await Task.Delay(800);
        await PerformAttestOnceAsync(node, prefix, updateFunc, silent: true, useTunnel: true);
    }
    
    public static async Task DisconnectBeforeStopAsync()
    {
        ProfileItem? node;
        lock (WatchLock)
        {
            node = _activeNode;
        }
        StopWatcher();

        if (node == null || string.IsNullOrWhiteSpace(node.Address))
            return;

        var prefix = ExtractTofuPrefix(node);
        var uuid = (node.Password ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(prefix) || string.IsNullOrEmpty(uuid))
            return;

        try
        {
            var host = node.Address.Trim();
            var port = node.Port > 0 ? node.Port : 443;
            var sni = ResolveProfileSni(node);
            var (_, signFunc) = LoadOrCreateDeviceKey();

            async Task<bool> TryDisconnectAsync(bool tunnel, int ms)
            {
                try
                {
                    var chReq = JsonSerializer.Serialize(new { uuid });
                    var (chCode, chBody) = await PostTofuJsonAsync(host, port, $"{prefix}/challenge", chReq, sni, useTunnel: tunnel, timeoutMs: ms);
                    if (chCode != 200) return false;

                    using var chDoc = JsonDocument.Parse(chBody);
                    if (!chDoc.RootElement.TryGetProperty("nonce", out var nonceProp)) return false;
                    var nonce = nonceProp.GetString() ?? string.Empty;
                    if (string.IsNullOrEmpty(nonce)) return false;

                    var sigB64 = Convert.ToBase64String(signFunc(Encoding.UTF8.GetBytes($"{uuid}:{nonce}")));
                    var discReq = JsonSerializer.Serialize(new { uuid, nonce, signature = sigB64 });
                    var (discCode, _) = await PostTofuJsonAsync(host, port, $"{prefix}/disconnect", discReq, sni, useTunnel: tunnel, timeoutMs: ms);
                    return discCode == 200;
                }
                catch
                {
                    return false;
                }
            }

            if (!await TryDisconnectAsync(true, 1000))
            {
                await TryDisconnectAsync(false, 2500);
            }
        }
        catch { }
    }
    
    public static void StopWatcher()
    {
        lock (WatchLock)
        {
            try { _watchCts?.Cancel(); } catch { }
            try { _watchCts?.Dispose(); } catch { }
            _watchCts = null;
            _activeNode = null;
            _activeUpdateFunc = null;
        }
    }

    private static void StartWatcher(ProfileItem node, Func<bool, string, Task>? updateFunc)
    {
        lock (WatchLock)
        {
            if (!_netHooked)
            {
                NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
                _netHooked = true;
            }

            _activeNode = node;
            _activeUpdateFunc = updateFunc;
            var cts = new CancellationTokenSource();
            _watchCts = cts;
            _ = RunHeartbeatLoopAsync(node, updateFunc, cts.Token);
        }
    }
    
    private static void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        ProfileItem? node;
        Func<bool, string, Task>? upd;
        CancellationToken token;

        lock (WatchLock)
        {
            if (_activeNode == null || _watchCts == null || _watchCts.IsCancellationRequested)
                return;
            var now = DateTime.UtcNow;
            if ((now - _lastNetTriggerUtc).TotalSeconds < 2.0)
                return;
            _lastNetTriggerUtc = now;
            node = _activeNode;
            upd = _activeUpdateFunc;
            token = _watchCts.Token;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(1500, token);
                if (token.IsCancellationRequested) return;
                var prefix = ExtractTofuPrefix(node);
                if (string.IsNullOrEmpty(prefix)) return;
                await PerformAttestOnceAsync(node, prefix, upd, silent: true, useTunnel: true);
            }
            catch { }
        }, token);
    }

    private static async Task RunHeartbeatLoopAsync(ProfileItem node, Func<bool, string, Task>? updateFunc, CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(120));
            while (await timer.WaitForNextTickAsync(token))
            {
                if (token.IsCancellationRequested) break;
                var prefix = ExtractTofuPrefix(node);
                if (string.IsNullOrEmpty(prefix)) break;
                await PerformAttestOnceAsync(node, prefix, updateFunc, silent: true, useTunnel: true);
            }
        }
        catch { }
    }

    private static async Task<bool> PerformAttestOnceAsync(ProfileItem node, string prefix, Func<bool, string, Task>? updateFunc, bool silent, bool useTunnel)
    {
        var uuid = (node.Password ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(uuid))
            return false;

        var host = node.Address.Trim();
        var port = node.Port > 0 ? node.Port : 443;
        var sni = ResolveProfileSni(node);
        var (platform, osDetail) = GetPlatformAndOsDetail();

        try
        {
            if (!silent && updateFunc != null)
                await updateFunc(false, $"[TOFU] Authenticating {platform} device against {host}:{port}...");

            var (pubKeyB64, signFunc) = LoadOrCreateDeviceKey();

            var chReq = JsonSerializer.Serialize(new { uuid });
            var (chCode, chBody) = await PostTofuJsonAsync(host, port, $"{prefix}/challenge", chReq, sni, useTunnel);
            if (chCode != 200)
            {
                if (!silent && updateFunc != null)
                    await updateFunc(true, chCode == 403 ? "WARNING VIRUS DETECTED!!!" : $"[TOFU] Challenge failed (HTTP {chCode})");
                return false;
            }

            using var chDoc = JsonDocument.Parse(chBody);
            if (!chDoc.RootElement.TryGetProperty("nonce", out var nonceProp))
                return false;
            var nonce = nonceProp.GetString() ?? string.Empty;
            if (string.IsNullOrEmpty(nonce))
                return false;

            var msgBytes = Encoding.UTF8.GetBytes($"{uuid}:{nonce}");
            var sigBytes = signFunc(msgBytes);
            var sigB64 = Convert.ToBase64String(sigBytes);

            var attReq = JsonSerializer.Serialize(new
            {
                uuid,
                nonce,
                pubkey = pubKeyB64,
                signature = sigB64,
                platform,
                os_detail = osDetail
            });

            var (attCode, attBody) = await PostTofuJsonAsync(host, port, $"{prefix}/attest", attReq, sni, useTunnel);
            if (attCode == 200)
            {
                if (!silent && updateFunc != null)
                {
                    var mode = "verified";
                    try
                    {
                        using var attDoc = JsonDocument.Parse(attBody);
                        if (attDoc.RootElement.TryGetProperty("mode", out var mProp))
                            mode = mProp.GetString() ?? "verified";
                    }
                    catch { }
                    await updateFunc(false, $"[TOFU] Verified ({mode}) - {platform} ({osDetail})");
                }
                return true;
            }

            if (updateFunc != null)
                await updateFunc(true, attCode == 403 ? "WARNING VIRUS DETECTED!!!" : $"[TOFU] Rejected (HTTP {attCode})");
            if (attCode == 403)
                StopWatcher();
            return false;
        }
        catch (Exception ex)
        {
            Logging.SaveLog("TofuAttestClient", ex);
            if (!silent && updateFunc != null)
                await updateFunc(true, $"[TOFU] Blocked: {ex.Message}");
            return false;
        }
    }
    
    private static (string platform, string osDetail) GetPlatformAndOsDetail()
    {
        if (OperatingSystem.IsWindows())
            return ("WPC", GetWindowsOsDetail());
        if (OperatingSystem.IsLinux())
            return ("LPC", GetLinuxOsDetail());
        return ("LPC", RuntimeInformation.OSDescription.Trim());
    }

    [SupportedOSPlatform("windows")]
    private static string GetWindowsOsDetail()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key != null)
            {
                var product = key.GetValue("ProductName")?.ToString() ?? "Windows";
                var displayVer = key.GetValue("DisplayVersion")?.ToString() ?? key.GetValue("ReleaseId")?.ToString() ?? "";
                var buildStr = key.GetValue("CurrentBuildNumber")?.ToString() ?? key.GetValue("CurrentBuild")?.ToString() ?? "";
                var ubr = key.GetValue("UBR")?.ToString() ?? "";

                if (int.TryParse(buildStr, out var buildNum) && buildNum >= 22000 && product.Contains("Windows 10", StringComparison.OrdinalIgnoreCase))
                    product = product.Replace("Windows 10", "Windows 11", StringComparison.OrdinalIgnoreCase);

                var fullBuild = string.IsNullOrEmpty(ubr) ? buildStr : $"{buildStr}.{ubr}";
                var parts = new List<string> { product.Trim() };
                if (!string.IsNullOrWhiteSpace(displayVer)) parts.Add(displayVer.Trim());
                if (!string.IsNullOrWhiteSpace(fullBuild)) parts.Add($"Build {fullBuild}");
                return string.Join(" ", parts);
            }
        }
        catch { }
        return $"Windows ({Environment.OSVersion.Version})";
    }

    private static string GetLinuxOsDetail()
    {
        var distro = "Linux";
        try
        {
            if (File.Exists("/etc/os-release"))
            {
                foreach (var line in File.ReadAllLines("/etc/os-release"))
                {
                    if (line.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))
                    {
                        distro = line["PRETTY_NAME=".Length..].Trim().Trim('"');
                        break;
                    }
                }
            }
        }
        catch { }

        var kernel = Environment.OSVersion.VersionString.Replace("Unix ", "").Trim();
        return string.IsNullOrWhiteSpace(kernel) ? distro : $"{distro} ({kernel})";
    }

    private static byte[] GetDeviceBindingKey()
    {
        var hwId = "v2rayn-hw";
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                hwId = key?.GetValue("MachineGuid")?.ToString() ?? Environment.MachineName;
            }
            else if (File.Exists("/etc/machine-id"))
            {
                hwId = File.ReadAllText("/etc/machine-id").Trim();
            }
        }
        catch { }

        var raw = $"{hwId}:{Environment.MachineName}:{Environment.UserName}:v2rayN-TOFU-P256";
        return SHA256.HashData(Encoding.UTF8.GetBytes(raw));
    }

    private static byte[] ProtectKeyBytes(byte[] plainBytes)
    {
        var aesKey = GetDeviceBindingKey();
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plainBytes.Length];
        using var aes = new AesGcm(aesKey, 16);
        aes.Encrypt(nonce, plainBytes, cipher, tag);

        var output = new byte[12 + 16 + cipher.Length];
        Buffer.BlockCopy(nonce, 0, output, 0, 12);
        Buffer.BlockCopy(tag, 0, output, 12, 16);
        Buffer.BlockCopy(cipher, 0, output, 28, cipher.Length);
        return output;
    }

    private static byte[] UnprotectKeyBytes(byte[] protectedBytes)
    {
        if (protectedBytes.Length < 29)
            throw new CryptographicException("Invalid key blob");

        var aesKey = GetDeviceBindingKey();
        var nonce = new byte[12];
        var tag = new byte[16];
        var cipher = new byte[protectedBytes.Length - 28];
        Buffer.BlockCopy(protectedBytes, 0, nonce, 0, 12);
        Buffer.BlockCopy(protectedBytes, 12, tag, 0, 16);
        Buffer.BlockCopy(protectedBytes, 28, cipher, 0, cipher.Length);

        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(aesKey, 16);
        aes.Decrypt(nonce, cipher, tag, plain);
        return plain;
    }

    private static (string pubKeyB64, Func<byte[], byte[]> signFunc) LoadOrCreateDeviceKey()
    {
        var keyPath = Utils.GetConfigPath("vpn_tofu_ec_p256.dat");
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        if (File.Exists(keyPath))
        {
            var enc = File.ReadAllBytes(keyPath);
            var pkcs8 = UnprotectKeyBytes(enc);
            ec.ImportPkcs8PrivateKey(pkcs8, out _);
        }
        else
        {
            var pkcs8 = ec.ExportPkcs8PrivateKey();
            var enc = ProtectKeyBytes(pkcs8);
            var tmpPath = keyPath + ".tmp";
            File.WriteAllBytes(tmpPath, enc);
            File.Move(tmpPath, keyPath, true);
            if (!OperatingSystem.IsWindows())
            {
                try { File.SetUnixFileMode(keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
            }
        }

        var pubKeyBase64 = Convert.ToBase64String(ec.ExportSubjectPublicKeyInfo());
        var savedEnc = File.ReadAllBytes(keyPath);

        return (pubKeyBase64, data =>
        {
            var pkcs8 = UnprotectKeyBytes(savedEnc);
            using var signer = ECDsa.Create();
            signer.ImportPkcs8PrivateKey(pkcs8, out _);
            return signer.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        });
    }

    private static async Task<TcpClient> ConnectSocks5TunnelAsync(string targetHost, int targetPort, CancellationToken ct)
    {
        var baseSocksPort = AppManager.Instance.GetLocalPort(EInboundProtocol.socks);
        var isTun = AppManager.Instance.Config?.TunModeItem?.EnableTun == true;
        var socksPort = isTun ? baseSocksPort + 10 : baseSocksPort;
        var tcp = new TcpClient();
        try
        {
            await tcp.ConnectAsync(Global.Loopback, socksPort, ct);
            var stream = tcp.GetStream();

            await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct);
            var greetResp = new byte[2];
            await stream.ReadExactlyAsync(greetResp, ct);
            if (greetResp[0] != 0x05 || greetResp[1] != 0x00)
                throw new InvalidOperationException("SOCKS5 auth failed");

            var hostBytes = Encoding.ASCII.GetBytes(targetHost);
            if (hostBytes.Length > 255)
                throw new InvalidOperationException("Host too long");

            var req = new byte[7 + hostBytes.Length];
            req[0] = 0x05;
            req[1] = 0x01; // CONNECT
            req[2] = 0x00;
            req[3] = 0x03; // DOMAINNAME
            req[4] = (byte)hostBytes.Length;
            Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
            req[5 + hostBytes.Length] = (byte)(targetPort >> 8);
            req[6 + hostBytes.Length] = (byte)(targetPort & 0xFF);
            await stream.WriteAsync(req, ct);

            var repHead = new byte[4];
            await stream.ReadExactlyAsync(repHead, ct);
            if (repHead[1] != 0x00)
                throw new InvalidOperationException($"SOCKS5 connect error {repHead[1]}");

            var skipLen = repHead[3] switch
            {
                0x01 => 4 + 2,
                0x04 => 16 + 2,
                0x03 => -1,
                _ => 0
            };
            if (skipLen == -1)
            {
                var lenBuf = new byte[1];
                await stream.ReadExactlyAsync(lenBuf, ct);
                skipLen = lenBuf[0] + 2;
            }
            if (skipLen > 0)
            {
                var skipBuf = new byte[skipLen];
                await stream.ReadExactlyAsync(skipBuf, ct);
            }

            return tcp;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private static async Task<(int statusCode, string body)> PostTofuJsonAsync(string host, int port, string path, string jsonBody, string sni, bool useTunnel, int timeoutMs = 8000)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(timeoutMs));
        TcpClient tcp;
        if (useTunnel)
        {
            tcp = await ConnectSocks5TunnelAsync("127.0.0.1", port, cts.Token);
        }
        else
        {
            tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, cts.Token);
        }

        using (tcp)
        {
            await using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = sni }, cts.Token);

            var bodyBytes = Encoding.UTF8.GetBytes(jsonBody);
            var reqHeader =
                $"POST {path} HTTP/1.1\r\n" +
                $"Host: {sni}\r\n" +
                $"Content-Type: application/json\r\n" +
                $"Content-Length: {bodyBytes.Length}\r\n" +
                $"Connection: close\r\n\r\n";

            await ssl.WriteAsync(Encoding.ASCII.GetBytes(reqHeader), cts.Token);
            await ssl.WriteAsync(bodyBytes, cts.Token);
            await ssl.FlushAsync(cts.Token);

            using var ms = new MemoryStream();
            var buf = new byte[4096];
            int n;
            while ((n = await ssl.ReadAsync(buf, cts.Token)) > 0)
            {
                ms.Write(buf, 0, n);
                if (ms.Length > 65536) break;
            }

            var respText = Encoding.UTF8.GetString(ms.ToArray());
            var sepIdx = respText.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (sepIdx < 0)
                return (0, respText);

            var headPart = respText[..sepIdx];
            var bodyPart = respText[(sepIdx + 4)..];
            var firstLine = headPart.Split("\r\n")[0];
            var parts = firstLine.Split(' ');
            var code = parts.Length >= 2 && int.TryParse(parts[1], out var c) ? c : 0;

            return (code, bodyPart);
        }
    }
}
