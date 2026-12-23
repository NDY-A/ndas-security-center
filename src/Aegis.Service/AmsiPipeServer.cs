using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Aegis.Core.Scanning;
using Aegis.Core.Service;
using Aegis.Core.Signatures;

namespace Aegis.Service;

public sealed class AmsiScanRequest
{
    public string? App { get; set; }
    public string? Name { get; set; }
    public long Session { get; set; }
    public string? Content { get; set; }
}

public sealed class AmsiScanResponse
{
    public string Verdict { get; set; } = "clean";
    public int Score { get; set; }
    public string? Name { get; set; }
}

/// <summary>
/// AMSI provider 专用轻量管道（NDAS.Amsi.v1）：宿主进程的 provider 把解码后的脚本内容同步送来，
/// 立即回判定。与 IpcServer 整块 ServiceStatus 应答分离，保证每条脚本往返只有一行小 JSON。
/// </summary>
public sealed class AmsiPipeServer
{
    private const int MaxContentBytes = 8 * 1024 * 1024;
    private const int MaxLineChars = 12 * 1024 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private readonly Func<SignatureSnapshot?> _signatures;
    private readonly Func<IReadOnlyCollection<string>> _allowedHashes;

    public AmsiPipeServer(Func<SignatureSnapshot?> signatures, Func<IReadOnlyCollection<string>> allowedHashes)
    {
        _signatures = signatures;
        _allowedHashes = allowedHashes;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        // 预热：首次 ScriptContentScanner 扫描（正则 JIT、ScriptEngine 模型加载）可超过 provider 的超时窗口。
        _ = Task.Run(WarmUp, CancellationToken.None);
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var pipe = CreatePipe();
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                _ = HandleAsync(pipe, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                try
                {
                    await Task.Delay(250, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    private void WarmUp()
    {
        try
        {
            ScriptContentScanner.Scan(Encoding.UTF8.GetBytes("Write-Output 1"), _signatures(), _allowedHashes());
        }
        catch
        {
            // Warm-up is best-effort.
        }
    }

    private static NamedPipeServerStream CreatePipe()
    {
        var security = new PipeSecurity();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var authenticatedUsers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(administrators, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(authenticatedUsers, PipeAccessRights.ReadWrite, AccessControlType.Allow));

        return NamedPipeServerStreamAcl.Create(
            ServiceProtocol.AmsiPipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            64 * 1024,
            64 * 1024,
            security);
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        await using (pipe.ConfigureAwait(false))
        {
            try
            {
                using var reader = new StreamReader(pipe, Utf8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
                using var writer = new StreamWriter(pipe, Utf8, bufferSize: 4096, leaveOpen: true) { AutoFlush = true };
                while (!cancellationToken.IsCancellationRequested && pipe.IsConnected)
                {
                    var line = await ReadLineCappedAsync(reader, cancellationToken).ConfigureAwait(false);
                    if (line is null)
                    {
                        break;
                    }

                    AmsiScanResponse response;
                    try
                    {
                        response = Process(line);
                    }
                    catch
                    {
                        response = new AmsiScanResponse();
                    }

                    await writer.WriteLineAsync(JsonSerializer.Serialize(response, JsonOptions)).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Service shutdown.
            }
            catch
            {
                // A client disconnect must not affect other clients.
            }
        }
    }

    private static async Task<string?> ReadLineCappedAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        var builder = new StringBuilder();
        var chunk = new char[4096];
        while (true)
        {
            var read = await reader.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read <= 0)
            {
                return builder.Length == 0 ? null : builder.ToString();
            }

            for (var index = 0; index < read; index++)
            {
                var ch = chunk[index];
                if (ch == '\n')
                {
                    if (builder.Length > 0 && builder[^1] == '\r')
                    {
                        builder.Length--;
                    }

                    return builder.ToString();
                }

                builder.Append(ch);
                if (builder.Length > MaxLineChars)
                {
                    return null;
                }
            }
        }
    }

    private AmsiScanResponse Process(string line)
    {
        if (line.Length == 0)
        {
            return new AmsiScanResponse();
        }

        var request = JsonSerializer.Deserialize<AmsiScanRequest>(line, JsonOptions);
        if (request?.Content is null)
        {
            return new AmsiScanResponse();
        }

        var content = Convert.FromBase64String(request.Content);
        if (content.Length == 0 || content.Length > MaxContentBytes)
        {
            return new AmsiScanResponse();
        }

        var result = ScriptContentScanner.Scan(content, _signatures(), _allowedHashes());
        if (result.Detected)
        {
            TryLogDetection(request, result);
        }

        return new AmsiScanResponse
        {
            Verdict = result.Detected ? "detected" : "clean",
            Score = result.Score,
            Name = result.ThreatName
        };
    }

    private static void TryLogDetection(AmsiScanRequest request, ScriptContentScanResult result)
    {
        try
        {
            Directory.CreateDirectory(ServicePaths.LogsRoot);
            var line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss} detected score={result.Score} name={result.ThreatName} " +
                       $"app={request.App} content={request.Name}{Environment.NewLine}";
            File.AppendAllText(Path.Combine(ServicePaths.LogsRoot, "amsi.log"), line);
        }
        catch
        {
            // Logging is best-effort.
        }
    }
}
