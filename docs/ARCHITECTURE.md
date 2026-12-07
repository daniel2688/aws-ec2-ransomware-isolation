# Arquitectura - Aislamiento de EC2 por ransomware

Diagrama: [`../diagrams/flujo-aislamiento-ec2.drawio`](../diagrams/flujo-aislamiento-ec2.drawio)

## Contexto multi-cuenta
| Cuenta | Rol en la solución |
|---|---|
| **Security** (us-west-2; Cognito e Identity Center en us-east-1) | Web, API, orquestador, auditoría, notificaciones |
| **Miembro** (≈40, región donde está la EC2) | Rol Invoker, Lambda de remediación, rol Exec, rol deny-all, SG de aislamiento |

## Componentes
| Recurso | Servicio | Función |
|---|---|---|
| Web | S3 privado + CloudFront (OAC) | Formulario, historial, exportación CSV |
| Login | Cognito (federado SAML) + IAM Identity Center | Correo corporativo + MFA |
| API | API Gateway REST + Cognito authorizer | `/isolate`, `/history` |
| Orquestador | Lambda Python 3.13 (Security) | Validación, AssumeRole, invocación, auditoría, correo |
| Auditoría | DynamoDB (PK `instance_id`, SK `timestamp`) | Quién, cuándo, por qué, resultado, antes/después |
| Notificación | SNS → correo Seguridad Cloud | Cuadro ANTES → DESPUÉS en texto plano |
| Remediación | Lambda Python 3.13 (miembro), 256 MB, timeout 2-5 min | Contención de la EC2 |
| Estado original | SSM Parameter Store `/ec2-isolation/<id>` | Base para revertir |

## Cadena de roles (mínimo privilegio)
```
Rol del orquestador (Security)        sts:AssumeRole  ─►  Invoker (miembro)
Rol Invoker (miembro)                 lambda:InvokeFunction (solo la remediación) + ec2:DescribeInstances
Rol Exec de la remediación (miembro)  modifica EC2 / ASG / SSM / PassRole(deny-all)
Rol deny-all (miembro)                Deny * en *  (se asigna a la EC2 aislada)
```
El Exec **no** es asumible por el orquestador (su trust es solo `lambda.amazonaws.com`): se evaluó que el orquestador ejecute los cambios directamente y se descartó por dar permisos de escritura amplios en todas las cuentas.

### Políticas clave
Orquestador (Security):
```json
[ {"Sid":"AssumeInvokerRole","Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::*:role/<InvokerRoleName>"},
  {"Sid":"PublishAlerts","Effect":"Allow","Action":"sns:Publish","Resource":"<SNS_ARN>"},
  {"Sid":"Audit","Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:Query","dynamodb:Scan","dynamodb:DeleteItem"],"Resource":"<DDB_ARN>"} ]
```
Invoker (miembro): `lambda:InvokeFunction` sobre la remediación y `ec2:DescribeInstances` (`*`). Trust: el rol del orquestador.

Exec (miembro):
```json
[ {"Sid":"Ec2ReadAndContain","Effect":"Allow","Action":["ec2:DescribeInstances","ec2:DescribeSecurityGroups","ec2:DescribeIamInstanceProfileAssociations","ec2:DescribeInstanceAttribute","ec2:CreateSnapshot","ec2:CreateTags","ec2:ModifyNetworkInterfaceAttribute","ec2:ModifyInstanceAttribute","ec2:ReplaceIamInstanceProfileAssociation","ec2:AssociateIamInstanceProfile"],"Resource":"*"},
  {"Sid":"AutoScalingStandby","Effect":"Allow","Action":"autoscaling:EnterStandby","Resource":"*"},
  {"Sid":"PassDenyAllRole","Effect":"Allow","Action":"iam:PassRole","Resource":"<DENY_ALL_ROLE_ARN>","Condition":{"StringEquals":{"iam:PassedToService":"ec2.amazonaws.com"}}},
  {"Sid":"SaveOriginalState","Effect":"Allow","Action":"ssm:PutParameter","Resource":"arn:aws:ssm:<region>:<member-account>:parameter/ec2-isolation/*"} ]
```
Deny-all: `{"Effect":"Deny","Action":"*","Resource":"*"}`. La v2 de la remediación puede requerir además `iam:GetInstanceProfile`.

## Secuencia de `POST /isolate`
1. API Gateway valida el ID token; el orquestador lee el email de los *claims*.
2. `parse_event` + `validate`: usuario (si `ALLOWED_USERS`), formato de cuenta/región/instancia, región permitida, motivo ≥ 5, cuenta permitida.
3. `AssumeRole` al Invoker (900 s).
4. `check_instance`: `DescribeInstances`; 404 `INSTANCE_NOT_FOUND` (con región sugerida) o 409 si está `terminated`/`shutting-down`.
5. `Invoke` de la remediación (RequestResponse, `read_timeout=130`, **0 reintentos**).
6. Estado `ISOLATED` o `ALREADY_ISOLATED`; auditoría en DynamoDB; correo SNS.
7. En error: `DENIED` (403), `REJECTED` (4xx), `FAILED` (5xx) - todos auditados; 403 y 5xx también notifican a Seguridad Cloud.

## Modelo de datos (DynamoDB)
| Atributo | Descripción |
|---|---|
| `instance_id` (PK), `timestamp` (SK, ISO UTC) | Clave; permite historial por instancia |
| `timestamp_lima`, `request_id`, `api_request_id` | Trazabilidad |
| `status` | `ISOLATED` \| `ALREADY_ISOLATED` \| `FAILED` \| `DENIED` \| `REJECTED` |
| `requested_by`, `source_ip`, `user_agent` | Quién y desde dónde |
| `account_id`, `region`, `reason` | Qué y por qué |
| `request_body`, `result`, `error` | Evidencia completa (incluye `before`/`after`, SG, snapshots) |

`/history` devuelve solo los campos necesarios (sin cuerpo ni IP). El borrado queda en CloudWatch y se notifica por SNS.

## Web
Login con PKCE; `sessionStorage` para el token; mensajes de error mapeados por código de negocio; pestaña **Historial** con filtro por ID, comparación antes/después de SGs e instance profile, borrado solo para admins con confirmación, y exportación CSV por selección. Temas claro/oscuro.

## Decisiones de diseño
| Decisión | Motivo |
|---|---|
| Disparo manual (sin GuardDuty/EventBridge) | El equipo usa antivirus propio + revisión manual |
| Orquestador + remediación separados | Mínimo privilegio y rollout por StackSet |
| Sin reintentos en `invoke` | Evitar doble aislamiento |
| Idempotencia por tag `Isolation=true` | No pisar el estado original guardado |
| Validación previa de la instancia | 404 claro en vez de `AccessDenied` y sugerencia de región |
| IaC con sufijo `-v2` junto a lo manual | Probar el stack sin tocar lo que ya funciona |
| Cognito/Identity Center manuales | Apps SAML de Identity Center no se crean por CloudFormation |

## Limitaciones
- API Gateway REST corta a 29 s; la Lambda sigue ejecutando.
- Reversión del aislamiento: manual, usando el estado guardado en SSM.
- Lista de cuentas hoy en `config.js` y `ALLOWED_ACCOUNTS`.
