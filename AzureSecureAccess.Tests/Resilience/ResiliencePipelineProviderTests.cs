using Azure;
using AzureSecureAccess.Exceptions;
using AzureSecureAccess.Resilience;

namespace AzureSecureAccess.Tests.Resilience;

public class ResiliencePipelineProviderTests
{
    #region IsTransient

    [Theory]
    [InlineData(0, true)]
    [InlineData(408, true)]
    [InlineData(429, true)]
    [InlineData(500, true)]
    [InlineData(502, true)]
    [InlineData(503, true)]
    [InlineData(504, true)]
    [InlineData(200, false)]
    [InlineData(400, false)]
    [InlineData(403, false)]
    [InlineData(404, false)]
    [InlineData(409, false)]
    public void IsTransient_ReturnsExpectedResult(int statusCode, bool expected)
    {
        var ex = new RequestFailedException(statusCode, "test");
        Assert.Equal(expected, ResiliencePipelineProvider.IsTransient(ex));
    }

    #endregion

    #region MapException — Secrets

    [Fact]
    public void MapException_Returns_KeyVaultSecretNotFoundException_For404_Secret()
    {
        var inner = new RequestFailedException(404, "Not Found");

        var result = ResiliencePipelineProvider.MapException(inner, "my-secret", "secreto");

        var typed = Assert.IsType<KeyVaultSecretNotFoundException>(result);
        Assert.Equal("my-secret", typed.SecretName);
        Assert.Same(inner, typed.InnerException);
        Assert.True(typed.IsFatal);
    }

    [Fact]
    public void MapException_Returns_KeyVaultAccessDeniedException_For403_Secret()
    {
        var inner = new RequestFailedException(403, "Forbidden");

        var result = ResiliencePipelineProvider.MapException(inner, "my-secret", "secreto");

        var ex = Assert.IsType<KeyVaultAccessDeniedException>(result);
        Assert.Contains("my-secret", ex.Message);
        Assert.Same(inner, ex.InnerException);
    }

    [Fact]
    public void MapException_Returns_KeyVaultOperationException_ForOtherStatus_Secret()
    {
        var inner = new RequestFailedException(401, "Unauthorized");

        var result = ResiliencePipelineProvider.MapException(inner, "my-secret", "secreto");

        var ex = Assert.IsType<KeyVaultOperationException>(result);
        Assert.Contains("my-secret", ex.Message);
        Assert.Same(inner, ex.InnerException);
    }

    #endregion

    #region MapException — Certificates

    [Fact]
    public void MapException_Returns_KeyVaultCertificateNotFoundException_For404_Certificate()
    {
        var inner = new RequestFailedException(404, "Not Found");

        var result = ResiliencePipelineProvider.MapException(inner, "my-cert", "certificado");

        var typed = Assert.IsType<KeyVaultCertificateNotFoundException>(result);
        Assert.Equal("my-cert", typed.CertificateName);
        Assert.Same(inner, typed.InnerException);
        Assert.True(typed.IsFatal);
    }

    [Fact]
    public void MapException_Returns_KeyVaultAccessDeniedException_For403_Certificate()
    {
        var inner = new RequestFailedException(403, "Forbidden");

        var result = ResiliencePipelineProvider.MapException(inner, "my-cert", "certificado");

        var ex = Assert.IsType<KeyVaultAccessDeniedException>(result);
        Assert.Contains("my-cert", ex.Message);
    }

    #endregion

    #region GetKeyVaultPipeline

    [Fact]
    public void GetKeyVaultPipeline_ReturnsNonNullPipeline()
    {
        var pipeline = ResiliencePipelineProvider.GetKeyVaultPipeline();
        Assert.NotNull(pipeline);
    }

    #endregion

    #region KeyVaultException.IsFatal

    [Fact]
    public void KeyVaultException_IsFatal_DefaultsToTrue()
        => Assert.True(new KeyVaultException("test").IsFatal);

    [Theory]
    [InlineData(503, false)]
    [InlineData(429, false)]
    [InlineData(0, false)]
    [InlineData(401, true)]
    [InlineData(409, true)]
    public void KeyVaultOperationException_IsFatal_UnlessTransient(int status, bool expected)
        => Assert.Equal(expected, new KeyVaultOperationException("test", new RequestFailedException(status, "error")).IsFatal);

    [Fact]
    public void KeyVaultSecretNotFoundException_ContainsSecretNameInMessage()
    {
        var ex = new KeyVaultSecretNotFoundException("test-secret", new RequestFailedException(404, "Not Found"));
        Assert.Contains("test-secret", ex.Message);
    }

    [Fact]
    public void KeyVaultCertificateNotFoundException_ContainsCertNameInMessage()
    {
        var ex = new KeyVaultCertificateNotFoundException("test-cert", new RequestFailedException(404, "Not Found"));
        Assert.Contains("test-cert", ex.Message);
    }

    #endregion
}

