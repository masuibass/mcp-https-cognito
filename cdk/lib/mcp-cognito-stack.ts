import * as cdk from "aws-cdk-lib";
import * as cognito from "aws-cdk-lib/aws-cognito";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as secretsmanager from "aws-cdk-lib/aws-secretsmanager";
import * as apigwv2 from "aws-cdk-lib/aws-apigatewayv2";
import * as apigwv2integrations from "aws-cdk-lib/aws-apigatewayv2-integrations";
import * as apigwv2authorizers from "aws-cdk-lib/aws-apigatewayv2-authorizers";
import { Construct } from "constructs";
import * as path from "path";

export class McpCognitoStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // ========== Cognito User Pool ==========
    const userPool = new cognito.UserPool(this, "McpUserPool", {
      userPoolName: "mcp-https-cognito-pool",
      selfSignUpEnabled: true,
      signInAliases: { email: true },
      autoVerify: { email: true },
      passwordPolicy: {
        minLength: 8,
        requireLowercase: true,
        requireUppercase: true,
        requireDigits: true,
        requireSymbols: false,
      },
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const cognitoDomain = userPool.addDomain("McpCognitoDomain", {
      cognitoDomain: { domainPrefix: `mcp-https-auth-${this.account}` },
    });

    // ========== API Gateway HTTP API ==========
    const httpApi = new apigwv2.HttpApi(this, "McpHttpApi", {
      apiName: "mcp-https-cognito-api",
      corsPreflight: {
        allowOrigins: ["*"],
        allowMethods: [apigwv2.CorsHttpMethod.ANY],
        allowHeaders: ["*"],
      },
    });

    // ========== Cognito App Client (OAuth proxy 専用) ==========
    const appClient = userPool.addClient("McpProxyClient", {
      userPoolClientName: "mcp-oauth-proxy",
      generateSecret: true,
      oAuth: {
        flows: { authorizationCodeGrant: true },
        scopes: [
          cognito.OAuthScope.OPENID,
          cognito.OAuthScope.EMAIL,
          cognito.OAuthScope.PROFILE,
        ],
        callbackUrls: [`${httpApi.apiEndpoint}/callback`],
        logoutUrls: [`${httpApi.apiEndpoint}`],
      },
      supportedIdentityProviders: [
        cognito.UserPoolClientIdentityProvider.COGNITO,
      ],
      authFlows: { userSrp: true, adminUserPassword: true },
    });

    // ========== Secrets Manager ==========
    const serverSecret = new secretsmanager.Secret(this, "McpOAuthSecret", {
      secretName: "mcp-https-cognito/oauth-secret",
      generateSecretString: {
        secretStringTemplate: JSON.stringify({
          cognitoClientId: appClient.userPoolClientId,
        }),
        generateStringKey: "serverSecret",
        excludePunctuation: true,
        passwordLength: 64,
      },
    });

    // Store Cognito client secret in the same secret (via custom resource or manual step)
    // Note: Cognito client secret is not directly accessible in CDK as a plain string.
    // The OAuth proxy Lambda will read it from Cognito at runtime using DescribeUserPoolClient.

    // ========== Shared environment for OAuth Lambdas ==========
    const oauthEnv = {
      COGNITO_USER_POOL_ID: userPool.userPoolId,
      COGNITO_CLIENT_ID: appClient.userPoolClientId,
      COGNITO_DOMAIN: `${cognitoDomain.domainName}.auth.${this.region}.amazoncognito.com`,
      API_URL: httpApi.apiEndpoint,
      SECRET_ARN: serverSecret.secretArn,
      REGION: this.region,
    };

    // ========== OAuth Metadata Lambda (Rust) ==========
    const oauthMetadataFn = new lambda.Function(this, "OAuthMetadataFn", {
      runtime: lambda.Runtime.PROVIDED_AL2023,
      architecture: lambda.Architecture.ARM_64,
      handler: "bootstrap",
      code: lambda.Code.fromAsset(
        path.join(__dirname, "../../target/lambda/oauth-metadata")
      ),
      environment: {
        API_URL: httpApi.apiEndpoint,
        RUST_LOG: "info",
      },
      timeout: cdk.Duration.seconds(10),
      memorySize: 128,
    });

    // ========== OAuth Proxy Lambda (Rust) ==========
    const oauthProxyFn = new lambda.Function(this, "OAuthProxyFn", {
      runtime: lambda.Runtime.PROVIDED_AL2023,
      architecture: lambda.Architecture.ARM_64,
      handler: "bootstrap",
      code: lambda.Code.fromAsset(
        path.join(__dirname, "../../target/lambda/oauth-proxy")
      ),
      environment: {
        ...oauthEnv,
        RUST_LOG: "info",
      },
      timeout: cdk.Duration.seconds(30),
      memorySize: 256,
    });

    // Grant the proxy Lambda access to Secrets Manager and Cognito
    serverSecret.grantRead(oauthProxyFn);
    userPool.grant(oauthProxyFn, "cognito-idp:DescribeUserPoolClient");

    // ========== Rust MCP Server Lambda ==========
    const mcpServerFn = new lambda.Function(this, "McpServerFn", {
      runtime: lambda.Runtime.PROVIDED_AL2023,
      architecture: lambda.Architecture.ARM_64,
      handler: "bootstrap",
      code: lambda.Code.fromAsset(
        path.join(__dirname, "../../target/lambda/mcp-https-cognito-server")
      ),
      timeout: cdk.Duration.seconds(30),
      memorySize: 256,
      environment: {
        RUST_LOG: "info",
      },
    });

    // ========== JWT Authorizer ==========
    // API Gateway HTTP API JWT Authorizer has special handling for Cognito:
    // - For access tokens: checks `client_id` claim against jwtAudience
    // - For ID tokens: checks `aud` claim against jwtAudience
    // Since all tokens are issued via our single proxy App Client, client_id always matches.
    const jwtAuthorizer = new apigwv2authorizers.HttpJwtAuthorizer(
      "CognitoJwtAuthorizer",
      `https://cognito-idp.${this.region}.amazonaws.com/${userPool.userPoolId}`,
      {
        jwtAudience: [appClient.userPoolClientId],
      }
    );

    // ========== API Gateway Routes ==========
    const metadataIntegration =
      new apigwv2integrations.HttpLambdaIntegration(
        "MetadataIntegration",
        oauthMetadataFn
      );

    const proxyIntegration = new apigwv2integrations.HttpLambdaIntegration(
      "ProxyIntegration",
      oauthProxyFn
    );

    const mcpIntegration = new apigwv2integrations.HttpLambdaIntegration(
      "McpIntegration",
      mcpServerFn
    );

    // OAuth Metadata (unauthenticated)
    httpApi.addRoutes({
      path: "/.well-known/{proxy+}",
      methods: [apigwv2.HttpMethod.GET],
      integration: metadataIntegration,
    });

    // OAuth Proxy (unauthenticated)
    httpApi.addRoutes({
      path: "/register",
      methods: [apigwv2.HttpMethod.POST],
      integration: proxyIntegration,
    });
    httpApi.addRoutes({
      path: "/authorize",
      methods: [apigwv2.HttpMethod.GET],
      integration: proxyIntegration,
    });
    httpApi.addRoutes({
      path: "/callback",
      methods: [apigwv2.HttpMethod.GET],
      integration: proxyIntegration,
    });
    httpApi.addRoutes({
      path: "/token",
      methods: [apigwv2.HttpMethod.POST],
      integration: proxyIntegration,
    });

    // MCP Server (authenticated)
    httpApi.addRoutes({
      path: "/mcp",
      methods: [
        apigwv2.HttpMethod.POST,
        apigwv2.HttpMethod.GET,
        apigwv2.HttpMethod.DELETE,
      ],
      integration: mcpIntegration,
      authorizer: jwtAuthorizer,
    });

    // ========== Outputs ==========
    new cdk.CfnOutput(this, "ApiUrl", {
      value: httpApi.apiEndpoint,
      description: "API Gateway endpoint URL",
    });
    new cdk.CfnOutput(this, "UserPoolId", {
      value: userPool.userPoolId,
      description: "Cognito User Pool ID",
    });
    new cdk.CfnOutput(this, "CognitoDomain", {
      value: `https://${cognitoDomain.domainName}.auth.${this.region}.amazoncognito.com`,
      description: "Cognito Hosted UI domain",
    });
    new cdk.CfnOutput(this, "ClientId", {
      value: appClient.userPoolClientId,
      description: "Cognito App Client ID (proxy)",
    });
  }
}
