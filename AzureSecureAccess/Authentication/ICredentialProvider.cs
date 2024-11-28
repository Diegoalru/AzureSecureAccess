using Azure.Core;

namespace AzureSecureAccess.Authentication;

public interface ICredentialProvider
{
    TokenCredential GetCredential();
}