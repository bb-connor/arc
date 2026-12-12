using System.Net;
using System.Text;
using Backbay.Chio;
using Xunit;

namespace Backbay.Chio.Tests;

public class ChioSidecarClientTests
{
    private const string EvaluateToken = "test-evaluate-token";
    private static readonly string ReceiptId = new('a', 64);
    private static readonly string ContentHash = new('b', 64);

    private static string StructuredVerifyResponse(bool authorized)
    {
        var truth = authorized ? "true" : "false";
        var result = authorized ? "allow" : "deny";
        return $$"""
        {
          "signature_valid": {{truth}},
          "signer_trusted": {{truth}},
          "receipt_id_valid": {{truth}},
          "parameter_hash_valid": {{truth}},
          "receipt_kind": "mediated_decision",
          "boundary_class": "prevent",
          "trust_level": "mediated",
          "result": "{{result}}",
          "authorized": {{truth}},
          "signer_key_hex": "{{new string('d', 64)}}",
          "ok": {{truth}}
        }
        """;
    }

    private static string AllowEvaluateResponse() => $$"""
        {
          "verdict": { "verdict": "allow" },
          "receipt": {
            "id": "{{ReceiptId}}",
            "request_id": "req-1",
            "route_pattern": "/pets",
            "method": "GET",
            "caller_identity_hash": "hash",
            "verdict": { "verdict": "allow" },
            "receipt_kind": "mediated_decision",
            "boundary_class": "prevent",
            "tool_origin": "caller_executed",
            "redaction_mode": "none",
            "trust_level": "mediated",
            "evidence": [],
            "response_status": 200,
            "timestamp": 1700000000,
            "content_hash": "{{ContentHash}}",
            "policy_hash": "policy",
            "kernel_key": "kernel",
            "signature": "signature"
          },
          "evidence": []
        }
        """;

    private static ChioHttpRequest SampleRequest() => new()
    {
        RequestId = "req-1",
        Method = "GET",
        RoutePattern = "/pets",
        Path = "/pets",
        Caller = CallerIdentity.CreateAnonymous(),
        Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    };

    private static HttpReceipt SampleReceipt() => new()
    {
        Id = ReceiptId,
        RequestId = "req-1",
        RoutePattern = "/pets",
        Method = "GET",
        CallerIdentityHash = "hash",
        Verdict = Verdict.Allow(),
        ReceiptKind = "mediated_decision",
        BoundaryClass = "prevent",
        ToolOrigin = "caller_executed",
        RedactionMode = "none",
        TrustLevel = "mediated",
        ResponseStatus = 200,
        Timestamp = 1700000000,
        ContentHash = ContentHash,
        PolicyHash = "policy",
        KernelKey = "kernel",
        Signature = "signature",
    };

    private static async Task Respond(HttpListenerContext context, string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        context.Response.StatusCode = 200;
        context.Response.ContentType = "application/json";
        await context.Response.OutputStream.WriteAsync(bytes);
        context.Response.Close();
    }

    [Fact]
    public async Task EvaluateSendsEvaluateCredential()
    {
        var port = GetFreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();

        var evaluateAuthorization = "";
        var verifyAuthorization = "";
        var sidecarTask = Task.Run(async () =>
        {
            var evaluateContext = await listener.GetContextAsync();
            evaluateAuthorization = evaluateContext.Request.Headers["Authorization"] ?? "";
            await Respond(evaluateContext, AllowEvaluateResponse());

            var verifyContext = await listener.GetContextAsync();
            verifyAuthorization = verifyContext.Request.Headers["Authorization"] ?? "";
            await Respond(verifyContext, StructuredVerifyResponse(true));
        });

        using var client = new ChioSidecarClient($"http://127.0.0.1:{port}", evaluateToken: EvaluateToken);
        var result = await client.EvaluateAsync(SampleRequest());
        await sidecarTask;

        Assert.True(result.Verdict.IsAllowed());
        Assert.Equal($"Bearer {EvaluateToken}", evaluateAuthorization);
        Assert.Equal($"Bearer {EvaluateToken}", verifyAuthorization);
    }

    [Fact]
    public async Task VerifySendsEvaluateCredential()
    {
        var port = GetFreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();

        var observedPath = "";
        var observedAuthorization = "";
        var sidecarTask = Task.Run(async () =>
        {
            var verifyContext = await listener.GetContextAsync();
            observedPath = verifyContext.Request.Url?.AbsolutePath ?? "";
            observedAuthorization = verifyContext.Request.Headers["Authorization"] ?? "";
            await Respond(verifyContext, StructuredVerifyResponse(true));
        });

        using var client = new ChioSidecarClient($"http://127.0.0.1:{port}", evaluateToken: EvaluateToken);
        var verification = await client.VerifyReceiptAsync(SampleReceipt());
        await sidecarTask;

        Assert.True(verification.Ok);
        Assert.Equal("/chio/verify", observedPath);
        Assert.Equal($"Bearer {EvaluateToken}", observedAuthorization);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task EvaluateFailsWithoutEvaluateTokenBeforeAnyRequest(string? token)
    {
        var port = GetFreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var contextTask = listener.GetContextAsync();

        using var client = new ChioSidecarClient($"http://127.0.0.1:{port}", evaluateToken: token);
        var ex = await Assert.ThrowsAsync<ChioSidecarException>(
            () => client.EvaluateAsync(SampleRequest())
        );

        Assert.Equal(ChioErrorCodes.SidecarEvaluateTokenMissing, ex.Code);
        Assert.Contains("evaluateToken", ex.Message);
        Assert.False(contextTask.IsCompleted);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task VerifyFailsWithoutEvaluateTokenBeforeAnyRequest(string? token)
    {
        var port = GetFreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var contextTask = listener.GetContextAsync();

        using var client = new ChioSidecarClient($"http://127.0.0.1:{port}", evaluateToken: token);
        var ex = await Assert.ThrowsAsync<ChioSidecarException>(
            () => client.VerifyReceiptAsync(SampleReceipt())
        );

        Assert.Equal(ChioErrorCodes.SidecarEvaluateTokenMissing, ex.Code);
        Assert.Contains("evaluateToken", ex.Message);
        Assert.False(contextTask.IsCompleted);
    }

    [Fact]
    public async Task HealthSendsNoCredential()
    {
        var port = GetFreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();

        var observedPath = "";
        string? observedAuthorization = "unset";
        var sidecarTask = Task.Run(async () =>
        {
            var healthContext = await listener.GetContextAsync();
            observedPath = healthContext.Request.Url?.AbsolutePath ?? "";
            observedAuthorization = healthContext.Request.Headers["Authorization"];
            await Respond(healthContext, """{"status":"ok"}""");
        });

        using var client = new ChioSidecarClient($"http://127.0.0.1:{port}", evaluateToken: EvaluateToken);
        var healthy = await client.HealthCheckAsync();
        await sidecarTask;

        Assert.True(healthy);
        Assert.Equal("/chio/health", observedPath);
        Assert.Null(observedAuthorization);
    }

    private static int GetFreePort()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
}
