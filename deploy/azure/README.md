# Azure deployment (not verified live)

`main.bicep` describes the lab on Azure Container Apps: an internal API, an external UI, PostgreSQL
Flexible Server, Log Analytics and a user-assigned managed identity.

**Status:** not compiled, not deployed. Azure was not reachable from the build environment, so the template is
unverified. Run `az bicep build --file deploy/azure/main.bicep` and a what-if before any use.

## Before deploying
- Build and push the API and UI images from `backend/Dockerfile` and `frontend/Dockerfile`.
- Set `fixtureAuth=false` and supply `authKeysJson` from a secret store. Fixture identities must not reach a shared environment.
- Supply `postgresAdminPassword` and, if the drafter should call Azure OpenAI, `azureOpenAiEndpoint`,
  `azureOpenAiDeployment` and `azureOpenAiApiKey`. The template never writes a real secret into the repository.
- Replace the managed identity with a Microsoft Entra workload identity and remove the admin password in a later hardening pass.

## Not yet in the template
- Private networking for PostgreSQL and the Container Apps environment.
- Azure OpenAI resource and managed-identity role assignments (the lab uses an API key input).
- Telemetry export to Azure Monitor (Compose sends spans to Jaeger when `OTEL_EXPORTER_OTLP_ENDPOINT` is set).
