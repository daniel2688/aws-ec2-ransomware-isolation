# AWS EC2 Ransomware Isolation (multi-cuenta)

> Herramienta web para que Soporte/Seguridad Cloud **contenga una EC2 comprometida en cualquier cuenta de la organización en menos de un minuto**, preservando evidencia forense y con auditoría completa de quién, cuándo y por qué.

![AWS](https://img.shields.io/badge/AWS-Lambda%20%7C%20API%20Gateway%20%7C%20Cognito-orange) ![Runtime](https://img.shields.io/badge/Python-3.13-blue) ![IaC](https://img.shields.io/badge/IaC-CloudFormation-informational) ![Uso](https://img.shields.io/badge/uso-interno%20SOC%20%7C%20Soporte-lightgrey)

Estado: **funcionando de punta a punta** (login, API, orquestador, aislamiento, correo SNS, historial) en la cuenta piloto. Despliegue multi-cuenta en curso.

## Tabla de contenidos
- [Cómo funciona](#cómo-funciona)
- [Qué hace el aislamiento](#qué-hace-el-aislamiento)
- [Arquitectura](#arquitectura)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Despliegue](#despliegue)
- [Configuración del orquestador](#configuración-del-orquestador)
- [API](#api)
- [Seguridad](#seguridad)
- [Estado y pendientes](#estado-y-pendientes)

## Cómo funciona
El equipo de seguridad detecta el compromiso con su antivirus y revisión manual (no se usa GuardDuty Malware Protection), por lo que el disparo es **manual**: una web (S3 + CloudFront) donde el analista inicia sesión con su correo corporativo (IAM Identity Center), elige cuenta y región, ingresa el/los ID de instancia y el ticket/motivo, y confirma escribiendo el ID.

1. Login: CloudFront → Cognito (PKCE) → IAM Identity Center (SAML, MFA).
2. `POST /isolate` a API Gateway (Cognito authorizer) → **Lambda orquestadora** en la cuenta Security.
3. El orquestador valida usuario, cuenta, región, instancia y motivo; asume el rol **Invoker** de la cuenta miembro y comprueba que la EC2 exista (si está en otra región, sugiere la correcta).
4. Invoca la **Lambda de remediación** de la cuenta miembro, que contiene la EC2.
5. Registra la solicitud en **DynamoDB** y envía por **SNS** un correo a Seguridad Cloud con el cuadro *antes → después*.

## Qué hace el aislamiento
| # | Acción | Para qué |
|---|---|---|
| 1 | Guarda el estado original en SSM (`/ec2-isolation/<id>`) | Poder revertir |
| 2 | Snapshots EBS etiquetados `forensics` | Evidencia forense |
| 3 | Protección contra terminación | Que nadie borre la evidencia |
| 4 | `EnterStandby` si pertenece a un Auto Scaling Group | Que el ASG no la reemplace |
| 5 | SG de aislamiento (`Purpose=isolation`, sin reglas) en **todas** las ENIs | Cortar la red |
| 6 | Instance profile **deny-all** | Quitar permisos AWS a la instancia |
| 7 | Tags `Isolation=true`, `IsolationDate`, `IsolationSource` | Idempotencia y trazabilidad |

## Arquitectura
Diagrama editable: [`diagrams/flujo-aislamiento-ec2.drawio`](diagrams/flujo-aislamiento-ec2.drawio). Detalle, cadena de roles IAM y modelo de datos en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```
Navegador ─► CloudFront ─► S3        Cognito ◄─SAML─► IAM Identity Center
   │ POST /isolate (ID token)
   ▼
API Gateway REST (Cognito authorizer) ─► Lambda orquestadora (Security)
        │ AssumeRole                       ├─► DynamoDB (auditoría)   └─► SNS (correo Seguridad Cloud)
        ▼
 Rol Invoker (cuenta miembro) ─► Lambda remediación (rol Exec) ─► EC2 → SG aislamiento + deny-all
```

## Estructura del repositorio
```
backend/orchestrator/lambda_function.py   Orquestador v7 (cuenta Security): /isolate, /history GET/DELETE
backend/remediation/lambda_function.py    Remediación (cuenta miembro) - ver nota de versión
web/                                      Front: index.html, app.js, history.js, ui.js, styles.css, config.example.js
infra/README.md                           Estado del IaC (CloudFormation) y plantillas pendientes de versionar
diagrams/flujo-aislamiento-ec2.drawio     Diagrama del flujo
docs/ARCHITECTURE.md                      Componentes, roles IAM, DynamoDB, errores
docs/DEPLOY.md                            Pasos de despliegue (Cognito, Identity Center, API GW, S3/CloudFront, miembros)
CHANGELOG.md
```
> **Nota de versión:** `backend/remediation` contiene la versión **v1**. El orquestador v7 espera que la remediación v2 devuelva `before`/`after` (SGs, instance profile, protección, ASG) para el correo y la pestaña de historial. Sin ellos funciona, pero el cuadro antes/después sale vacío. Reemplazar por la v2 desplegada.

## Despliegue
Resumen (detalle completo en [`docs/DEPLOY.md`](docs/DEPLOY.md)):
1. **Cuentas miembro** (StackSet sobre la OU o IaC): rol Invoker, rol Exec + Lambda de remediación, rol/instance profile deny-all y SG de aislamiento.
2. **Cuenta Security** (CloudFormation, us-west-2): Lambda orquestadora + rol, API Gateway, S3 (web y código), CloudFront, DynamoDB con deletion protection, SNS.
3. **Manual**: Cognito (user pool federado, app client público) e IAM Identity Center (app SAML). Identity Center no permite crear apps SAML por CloudFormation.
4. Subir `web/` (con `config.js` propio) al bucket y invalidar CloudFront.

## Configuración del orquestador
| Variable | Req. | Descripción |
|---|---|---|
| `INVOKER_ROLE_NAME` | Sí | Rol Invoker en las cuentas miembro |
| `ISOLATION_LAMBDA_NAME` | Sí | Lambda de remediación en las cuentas miembro |
| `SNS_TOPIC_ARN` | Sí | Tópico de notificación a Seguridad Cloud |
| `ALLOWED_ACCOUNTS` | Sí* | Cuentas permitidas (12 dígitos, separadas por coma) |
| `ALLOWED_ORIGIN` | Sí | Origen CloudFront (CORS), sin barra final |
| `AUDIT_TABLE` | Recom. | Tabla DynamoDB; **obligatoria** para `/history` |
| `ALLOWED_USERS` | No | Correos autorizados; vacío = cualquier usuario autenticado |
| `ADMIN_USERS` | No | Correos que pueden eliminar registros del historial |
| `ALLOWED_REGIONS` | No | Default `us-west-2,us-east-1` |

\* Si queda vacía no se restringe por cuenta; no recomendado.

## API
| Método y ruta | Descripción |
|---|---|
| `POST /isolate` | Body `{accountId, region, instanceId, reason}` (motivo ≥ 5 caracteres) |
| `GET /history?instanceId=&limit=` | Historial (ID completo = consulta exacta; ≥ 4 caracteres = búsqueda parcial) |
| `DELETE /history?instanceId=&timestamp=` | Elimina un registro (solo `ADMIN_USERS`; avisa por SNS) |

Códigos de negocio: `INSTANCE_NOT_FOUND` (404, con `suggestedRegion`), `INSTANCE_TERMINATED` (409), `REGION_NOT_ALLOWED` (400), `LAMBDA_NOT_DEPLOYED` (502), `CONFIG_ERROR` (500).

## Seguridad
- **Mínimo privilegio encadenado**: orquestador → *solo* `AssumeRole` al Invoker → *solo* `lambda:InvokeFunction` (+ `ec2:DescribeInstances`) → la Lambda Exec es quien modifica la EC2. Comprometer el orquestador permite *pedir* un aislamiento, no modificar EC2 libremente.
- Autorización real en el backend (`ALLOWED_USERS`, `ALLOWED_ACCOUNTS`, `ALLOWED_REGIONS`); la web es solo comodidad.
- Acción de alto impacto: confirmación escribiendo el ID, motivo obligatorio, auditoría en DynamoDB y correo a Seguridad Cloud.
- Sin reintentos automáticos en la invocación (no aislar dos veces); idempotente por tag.
- Errores al navegador sin ARNs ni roles; detalle solo en CloudWatch Logs.
- Token en `sessionStorage`, PKCE, CSP sin scripts inline, S3 privado con OAC.

## Estado y pendientes
- Límite de 29 s de API Gateway REST: si el aislamiento tarda más, la web muestra "sin respuesta a tiempo" pero la Lambda continúa y Seguridad Cloud recibe el correo. Opción futura: invocación asíncrona + consulta de estado.
- Lista de cuentas automática desde AWS Organizations (endpoint de cuentas en el orquestador) en lugar de `accounts` en `config.js`.
- Dominio propio con zona pública para CloudFront.
- Rollout de las plantillas a las ~40 cuentas de la organización; reversión controlada con aprobación; WAF.

---
**Aviso:** proyecto de referencia de seguridad y gobernanza en AWS. No incluye identificadores reales (cuentas, user pools, app clients, URLs); usar `config.example.js` y parámetros de CloudFormation.
