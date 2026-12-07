# Infraestructura (CloudFormation)

Estado del IaC de este proyecto:

| Plantilla | Alcance | Estado |
|---|---|---|
| `security-stack.yaml` | Cuenta Security (us-west-2): Lambda orquestadora + rol, S3 (web y código), CloudFront (OAC), API Gateway (authorizer Cognito), DynamoDB con deletion protection, SNS. Recursos con sufijo `-v2`. | Desplegada en pruebas (2026-12-02). **Pendiente de versionar en este repo.** |
| `member-global.yaml` | Cuenta miembro (una vez por cuenta): rol Exec, rol Invoker, rol deny-all e instance profile | **Pendiente de versionar** |
| `member-regional.yaml` | Cuenta miembro (por región): Lambda de remediación y SG de aislamiento | **Pendiente de versionar** |

Las plantillas se generaron en conversaciones previas y no estaban en la carpeta de trabajo al armar este repo. Copiarlas aquí tal como están desplegadas para que el repo sea la fuente de verdad.

Parámetros principales de `security-stack.yaml`: `CognitoUserPoolArn`, `AllowedAccountIds`, `InvokerRoleArns`, `InvokerRoleName`, `RemediationFunctionName`, `AdminUsers`, `AllowedUsers`, `CodeKey` (vacío en el primer despliegue; luego subir el zip y actualizar), `DomainName`/`CertificateArn` (opcional), `KmsKeyArn`, `LogRetentionDays` y nombres de recursos.

Cognito e IAM Identity Center permanecen **manuales** (las apps SAML de Identity Center no se crean por CloudFormation).
