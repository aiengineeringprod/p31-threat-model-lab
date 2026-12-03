// P31 threat model lab: Container Apps (internal API, external UI), PostgreSQL Flexible Server, Log Analytics.
// Not compiled or deployed from this workspace. Validate with `az bicep build` before use.
// Secrets arrive as secure parameters and are stored as Container Apps secrets, never in this file.
@description('Short prefix for resource names. Lowercase letters and digits only.')
param namePrefix string = 'p31threat'

param location string = resourceGroup().location

@secure()
@description('PostgreSQL administrator password. Supply from a secret store, never commit it.')
param postgresAdminPassword string

@description('Container image for the API, built from backend/Dockerfile.')
param apiImage string

@description('Container image for the UI, built from frontend/Dockerfile.')
param uiImage string

@secure()
@description('JSON object mapping API keys to {tenant_id, caller_id, role}. Required when fixtureAuth is false.')
param authKeysJson string = '{}'

@description('Set false for any shared environment so the fixture sign-in endpoint is disabled.')
param fixtureAuth bool = false

@description('Azure OpenAI endpoint for the drafter. Leave empty to keep the fixture drafter.')
param azureOpenAiEndpoint string = ''

param azureOpenAiDeployment string = ''

@secure()
param azureOpenAiApiKey string = ''

var suffix = uniqueString(resourceGroup().id)
var dbName = 'p31'

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefix}-id-${suffix}'
  location: location
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${namePrefix}-logs-${suffix}'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${namePrefix}-env-${suffix}'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = {
  name: '${namePrefix}-pg-${suffix}'
  location: location
  sku: {
    name: 'Standard_B1ms'
    tier: 'Burstable'
  }
  properties: {
    version: '16'
    administratorLogin: 'p31admin'
    administratorLoginPassword: postgresAdminPassword
    storage: { storageSizeGB: 32 }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    network: { publicNetworkAccess: 'Enabled' }
  }
}

resource database 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2023-12-01-preview' = {
  parent: postgres
  name: dbName
}

resource api 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${namePrefix}-api'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      ingress: {
        external: false
        targetPort: 8000
        transport: 'http'
      }
      secrets: [
        { name: 'database-url', value: 'postgresql+asyncpg://p31admin:${postgresAdminPassword}@${postgres.properties.fullyQualifiedDomainName}:5432/${dbName}?ssl=require' }
        { name: 'auth-keys', value: authKeysJson }
        { name: 'azure-openai-key', value: azureOpenAiApiKey }
      ]
    }
    template: {
      containers: [
        {
          name: 'api'
          image: apiImage
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'DATABASE_URL', secretRef: 'database-url' }
            { name: 'AUTH_KEYS', secretRef: 'auth-keys' }
            { name: 'FIXTURE_AUTH', value: string(fixtureAuth) }
            { name: 'MODEL_PROVIDER', value: empty(azureOpenAiEndpoint) ? 'fixture' : 'azure' }
            { name: 'AZURE_OPENAI_ENDPOINT', value: azureOpenAiEndpoint }
            { name: 'AZURE_OPENAI_DEPLOYMENT', value: azureOpenAiDeployment }
            { name: 'AZURE_OPENAI_API_KEY', secretRef: 'azure-openai-key' }
          ]
          probes: [
            {
              type: 'Readiness'
              httpGet: { path: '/health/ready', port: 8000 }
            }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 3 }
    }
  }
}

resource ui 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${namePrefix}-ui'
  location: location
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
      }
    }
    template: {
      containers: [
        {
          name: 'ui'
          image: uiImage
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: [
            { name: 'BACKEND_UPSTREAM', value: 'https://${api.properties.configuration.ingress.fqdn}' }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 2 }
    }
  }
}

output uiUrl string = 'https://${ui.properties.configuration.ingress.fqdn}'
output apiInternalFqdn string = api.properties.configuration.ingress.fqdn
