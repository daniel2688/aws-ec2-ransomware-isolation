/* Copiar a config.js y completar. config.js esta en .gitignore. */
window.APP_CONFIG = {
  cognitoDomain: "https://<prefijo>.auth.<region-cognito>.amazoncognito.com",
  clientId: "<app-client-id-publico-sin-secret>",
  identityProvider: "IdentityCenter",
  redirectUri: window.location.origin,
  apiUrl: "https://<api-id>.execute-api.<region>.amazonaws.com/<stage>/isolate",
  // Cuentas elegibles (deben coincidir con ALLOWED_ACCOUNTS de la Lambda orquestadora)
  accounts: [ { id: "<ACCOUNT_ID_12_DIGITOS>", name: "<nombre>" } ],
  regions: ["us-west-2", "us-east-1"],
  requestTimeoutMs: 35000
};
