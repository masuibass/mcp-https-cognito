#!/usr/bin/env node
import "source-map-support/register";
import * as cdk from "aws-cdk-lib";
import { McpCognitoStack } from "../lib/mcp-cognito-stack";

const app = new cdk.App();
new McpCognitoStack(app, "McpCognitoStack", {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: process.env.CDK_DEFAULT_REGION,
  },
});
