# Guía de despliegue - Aislamiento de EC2

Región de la solución: **us-west-2** (Cognito e Identity Center en **us-east-1**). Probar siempre primero con una EC2 de laboratorio.

## 1. Cuenta miembro (por cuenta y región con EC2)
Recomendado: CloudFormation StackSets sobre la OU (o tu IaC en Bitbucket). Recursos necesarios:
- `role-ec2-isolation-invoker`: trust al rol del orquestador de Security; permisos `lambda:InvokeFunction` (solo la remediación) y `ec2:DescribeInstances`.
- `role-ec2-isolation-exec`: trust `lambda.amazonaws.com`; política de [ARCHITECTURE.md](ARCHITECTURE.md#políticas-clave) + `AWSLambdaBasicExecutionRole`.
- `lambda-ec2-isolation-remediation`: Python 3.13, handler `lambda_function.lambda_handler`, 256 MB, timeout 2-5 min, **sin VPC**, variable `DENY_ALL_PROFILE=role-for-ec2-deny-all` (nombre del *instance profile*, no ARN). Código: `backend/remediation/`.
- `role-for-ec2-deny-all` + su instance profile (política `Deny * en *`).
- SG de aislamiento por VPC, sin reglas, con tag `Purpose=isolation` (la Lambda lo busca por tag; si no existe falla **antes** de cambiar nada).
- La Lambda debe existir en **cada región** donde haya EC2.

## 2. Cuenta Security
Plantilla de CloudFormation (Lambda + rol, S3 web y código, CloudFront con OAC, API Gateway con authorizer Cognito, DynamoDB con deletion protection, SNS). Cognito e Identity Center se pasan como parámetro. Ver [`../infra/README.md`](../infra/README.md).

Orquestador: Python 3.13, handler `lambda_function.lambda_handler`, timeout 150 s. Variables en el [README](../README.md#configuración-del-orquestador). Su rol necesita `sts:AssumeRole` al Invoker, `sns:Publish` y `dynamodb:PutItem/Query/Scan/DeleteItem`.

## 3. Cognito (manual)
1. User pool sin registro propio (solo federados); dominio Hosted UI con prefijo propio.
2. IdP **SAML** llamado `IdentityCenter`, con la metadata URL del app de Identity Center; mapear `email` → `email`.
3. App client **público (sin secret)**: *Authorization code grant*, scopes `openid email profile`, solo el IdP `IdentityCenter`. Callback y Sign-out URL: `https://<cloudfront>/`.

## 4. IAM Identity Center (manual)
1. Applications → Add application → *custom SAML 2.0*.
2. ACS URL `https://<dominio-cognito>/saml2/idpresponse`; Audience `urn:amazon:cognito:sp:<USER_POOL_ID>`.
3. Subject `${user:email}` (emailAddress) y atributo `email` = `${user:email}`.
4. Asignar solo el grupo de Soporte/Seguridad Cloud autorizado.

## 5. API Gateway (si no se usa la plantilla)
- Recursos `/isolate` (POST) y `/history` (GET, DELETE), integración **Lambda proxy**.
- Authorizer **Cognito User Pool** (header `Authorization`, ID token sin `Bearer`).
- CORS: OPTIONS (mock) con `Allow-Origin` = CloudFront, `Allow-Headers: Content-Type,Authorization`, `Allow-Methods` con los métodos usados; Gateway Responses 4XX/5XX con el mismo origen.
- Throttling bajo (p. ej. 2 req/s, burst 5).

## 6. Web
```bash
cd web && cp config.example.js config.js   # completar cognitoDomain, clientId, apiUrl, accounts, regions
aws s3 sync . s3://<bucket-web> --exclude config.example.js
aws cloudfront create-invalidation --distribution-id <ID> --paths "/*"
```
Si la región del API no es us-west-2, ajustar el `connect-src` del CSP en `index.html`.

## 7. Pruebas
1. Login corporativo → aparece el formulario.
2. Aislar la EC2 de laboratorio → resultado verde, correo SNS, EC2 sin red ni permisos, registro en Historial.
3. Negativos: usuario fuera de `ALLOWED_USERS` (403), ID inválido (400), sin sesión (401), instancia en otra región (404 con región sugerida), instancia ya aislada (`ALREADY_ISOLATED`).

## Troubleshooting
| Síntoma | Causa / solución |
|---|---|
| `ResourceNotFoundException` al invocar | La Lambda de remediación no existe en esa cuenta/región o `ISOLATION_LAMBDA_NAME` no coincide |
| `AccessDenied` en `AssumeRole` | El trust del Invoker no apunta al nombre real del rol del orquestador |
| 403 aunque la web muestre la cuenta | La cuenta no está en `ALLOWED_ACCOUNTS` |
| "Sin respuesta a tiempo" | Límite de 29 s de API GW; revisar el correo SNS (la Lambda continúa) |
| Falla "No existe SG con tag Purpose=isolation" | Crear el SG de aislamiento en la VPC de la instancia |
| Error SAML (audience) | `urn:amazon:cognito:sp:<USER_POOL_ID>` no coincide tras recrear el user pool |
| `/history` responde 503 | Falta `AUDIT_TABLE` |
