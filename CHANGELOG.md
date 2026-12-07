# Changelog - Aislamiento de EC2 por ransomware

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [0.7.0] - 2026-12-02
### Añadido
- Orquestador v7: correo a Seguridad Cloud con cuadro antes → después; validación previa de la instancia (404 con región sugerida); errores de permisos controlados sin exponer ARNs.
- Historial consultable (`GET /history`) con antes/después de SGs e instance profile; borrado solo para `ADMIN_USERS` (`DELETE /history`) con aviso por SNS.
- Web v4: pestaña Historial con filtros, exportación CSV, temas claro/oscuro.
- Stack CloudFormation de la cuenta Security (recursos `-v2`) desplegado en pruebas.

## [0.2.0]
### Añadido
- Auditoría en DynamoDB, publicación con S3 + CloudFront.
- Cognito en us-east-1 federado con IAM Identity Center.

## [0.1.0]
### Añadido
- Orquestador v2 (API Gateway REST + Cognito authorizer), Lambda de remediación y cadena de roles Invoker → Exec → deny-all.
- Web inicial (S3) con confirmación escribiendo el ID de la instancia.

### Pendiente
- Plantillas de cuentas miembro y rollout a ~40 cuentas; lista de cuentas desde Organizations; dominio propio; reversión controlada; WAF.
