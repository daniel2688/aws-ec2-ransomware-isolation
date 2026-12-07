"""
lambda-ec2-isolation-orchestrator  (cuenta Security)  - Python 3.13
Version 7: correo a Seguridad Cloud con cuadro antes -> despues (texto plano legible); backend de la web (API Gateway REST + Cognito authorizer) + auditoria en DynamoDB
+ validacion previa: la instancia debe existir en la region indicada (404 INSTANCE_NOT_FOUND con
  region sugerida) y errores de Lambda/permisos controlados (sin exponer ARNs ni roles al navegador)
+ historial consultable (GET /history) con el ANTES/DESPUES de SGs e instance profile
(los datos vienen en la respuesta de la Lambda de remediacion v2).

Rutas (misma Lambda, proxy):
  POST /isolate   aisla una EC2 (flujo de abajo)
  GET  /history   consulta el historial de DynamoDB. Parametros opcionales:
                  instanceId (ID completo = consulta exacta; fragmento >= 4 caracteres = busqueda parcial),
                  limit (1-200, por defecto 100)

Flujo de /isolate:
  1. API Gateway valida el ID token de Cognito y reenvia la solicitud (proxy).
  2. Se identifica al usuario (email del token), se valida que este autorizado.
  3. Se validan cuenta, region, instancia y motivo.
  4. Se asume el rol Invoker en la cuenta miembro y se invoca la Lambda de aislamiento.
  5. Se registra la solicitud en DynamoDB (quien, cuando, por que, resultado, cuerpo).
  6. Se notifica por SNS y se responde a la web con CORS.

Variables de entorno:
  INVOKER_ROLE_NAME       nombre del rol Invoker en las cuentas miembro
  ISOLATION_LAMBDA_NAME   nombre de la Lambda de aislamiento
  SNS_TOPIC_ARN           ARN completo del topico SNS
  ALLOWED_ACCOUNTS        cuentas permitidas, separadas por coma (12 digitos)
  ALLOWED_ORIGIN          origen de la web, ej. https://dxxxx.cloudfront.net (sin barra final)
  AUDIT_TABLE             nombre de la tabla DynamoDB de auditoria (ddb-ec2-isolation-audit).
                          Opcional para aislar; OBLIGATORIA para consultar /history
                          (el rol necesita dynamodb:PutItem, dynamodb:Query y dynamodb:Scan)
  ADMIN_USERS             (opcional) emails que pueden ELIMINAR registros del historial (icono de tacho),
                          separados por coma. Vacio = nadie puede borrar. Requiere dynamodb:DeleteItem.
  ALLOWED_USERS           (opcional) emails autorizados, separados por coma. Vacio = cualquier
                          usuario autenticado por el authorizer
  ALLOWED_REGIONS         (opcional) regiones habilitadas, separadas por coma. Por defecto
                          us-west-2,us-east-1 (las mismas de config.js). Tambien se usan para sugerir
                          en que region SI existe la instancia cuando no se encuentra en la elegida

Permiso requerido en el rol Invoker de CADA cuenta miembro (ademas de lambda:InvokeFunction):
  ec2:DescribeInstances  (Resource "*")
"""
import json
import logging
import os
import re
import textwrap
import uuid
from datetime import datetime, timedelta, timezone

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# 1) CONFIGURACION
# ---------------------------------------------------------------------------
INVOKER_ROLE_NAME = os.environ["INVOKER_ROLE_NAME"]
ISOLATION_LAMBDA_NAME = os.environ["ISOLATION_LAMBDA_NAME"]
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "").rstrip("/")
AUDIT_TABLE = os.environ.get("AUDIT_TABLE", "")  # si esta vacia, no se registra auditoria

ALLOWED_ACCOUNTS = {
    a.strip() for a in os.environ.get("ALLOWED_ACCOUNTS", "").split(",")
    if re.fullmatch(r"\d{12}", a.strip())
}
ALLOWED_USERS = {
    u.strip().lower() for u in os.environ.get("ALLOWED_USERS", "").split(",") if u.strip()
}

ADMIN_USERS = {
    u.strip().lower() for u in os.environ.get("ADMIN_USERS", "").split(",") if u.strip()
}

ALLOWED_REGIONS = [
    r.strip() for r in os.environ.get("ALLOWED_REGIONS", "us-west-2,us-east-1").split(",") if r.strip()
]

sts = boto3.client("sts")
sns = boto3.client("sns", region_name=SNS_TOPIC_ARN.split(":")[3])
audit_table = boto3.resource("dynamodb").Table(AUDIT_TABLE) if AUDIT_TABLE else None
LIMA = timezone(timedelta(hours=-5))  # hora de Lima (UTC-5, sin horario de verano)

RE_ACCOUNT = re.compile(r"\d{12}")
RE_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d")
RE_INSTANCE = re.compile(r"i-[0-9a-f]{8,17}")


class HttpError(Exception):
    """Error con codigo HTTP para devolver al navegador (400 datos invalidos, 403 sin permiso,
    404 instancia no encontrada, 409 instancia terminada, 5xx problema del servicio).
    error_code: codigo de negocio que la web traduce a un mensaje (INSTANCE_NOT_FOUND, etc.).
    extra: campos adicionales para la respuesta (p. ej. suggestedRegion)."""
    def __init__(self, code: int, message: str, error_code: str = "", **extra):
        super().__init__(message)
        self.code = code
        self.error_code = error_code
        self.extra = extra


# ---------------------------------------------------------------------------
# 2) LECTURA DEL EVENTO Y AUTORIZACION
# ---------------------------------------------------------------------------
def get_caller(event: dict) -> str:
    """Email del usuario segun los claims que el authorizer de Cognito deja en el evento."""
    claims = (event.get("requestContext", {}).get("authorizer") or {}).get("claims") or {}
    return str(claims.get("email", "")).lower()


def parse_event(event: dict) -> dict:
    caller = get_caller(event)
    if not caller:
        raise HttpError(403, "No se pudo identificar al usuario")
    if ALLOWED_USERS and caller not in ALLOWED_USERS:
        raise HttpError(403, "Usuario no autorizado para aislar instancias")

    body = event.get("body")
    try:
        if isinstance(body, str):
            body = json.loads(body)
    except json.JSONDecodeError:
        raise HttpError(400, "Cuerpo JSON invalido")
    if not isinstance(body, dict):
        raise HttpError(400, "Solicitud invalida")

    try:
        return {
            "account_id": str(body["accountId"]),
            "region": str(body["region"]),
            "instance_id": str(body["instanceId"]).lower(),
            "reason": str(body.get("reason", "")).strip()[:300],
            "requested_by": caller,
            "finding_type": "manual",
            "trigger": f"manual:{caller}",
        }
    except KeyError as exc:
        raise HttpError(400, f"Falta el campo {exc}")


def validate(data: dict) -> None:
    if not RE_ACCOUNT.fullmatch(data["account_id"]):
        raise HttpError(400, "accountId invalido")
    if not RE_REGION.fullmatch(data["region"]):
        raise HttpError(400, "region invalida")
    if ALLOWED_REGIONS and data["region"] not in ALLOWED_REGIONS:
        raise HttpError(400, f"La región {data['region']} no está habilitada para el aislamiento.",
                        "REGION_NOT_ALLOWED")
    if not RE_INSTANCE.fullmatch(data["instance_id"]):
        raise HttpError(400, "instanceId invalido")
    if len(data["reason"]) < 5:
        raise HttpError(400, "Se requiere ticket o motivo (minimo 5 caracteres)")
    if ALLOWED_ACCOUNTS and data["account_id"] not in ALLOWED_ACCOUNTS:
        raise HttpError(403, "Cuenta no autorizada")


# ---------------------------------------------------------------------------
# 3) AISLAMIENTO (asumir Invoker + invocar Lambda de la cuenta miembro)
# ---------------------------------------------------------------------------
def _member_client(service: str, region: str, creds: dict, **config):
    """Cliente boto3 con las credenciales temporales del rol Invoker de la cuenta miembro."""
    return boto3.client(
        service,
        region_name=region,
        config=Config(**config),
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def _find_instance(creds: dict, region: str, instance_id: str):
    """Devuelve la instancia (dict de describe_instances) o None si NO existe en esa region."""
    ec2 = _member_client("ec2", region, creds, connect_timeout=5, read_timeout=10,
                         retries={"max_attempts": 3, "mode": "standard"})
    try:
        resp = ec2.describe_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed"):
            return None
        if code in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
            # Detalle solo a CloudWatch; al navegador un mensaje controlado (sin ARNs ni roles)
            logger.error("Sin permiso ec2:DescribeInstances en %s: %s", region, exc)
            raise HttpError(500, "El servicio no tiene permiso para consultar instancias EC2 en la "
                                 "cuenta/región indicada. Contacta a Cloud Operations.", "CONFIG_ERROR")
        raise
    reservations = resp.get("Reservations") or []
    if reservations and reservations[0].get("Instances"):
        return reservations[0]["Instances"][0]
    return None


def check_instance(data: dict, creds: dict) -> None:
    """Verifica que la instancia exista en la region indicada y no este terminada.
    Si no existe, busca en las demas regiones habilitadas para ayudar al operador."""
    inst = _find_instance(creds, data["region"], data["instance_id"])
    if inst is None:
        suggested = ""
        for other in ALLOWED_REGIONS:
            if other == data["region"]:
                continue
            try:
                if _find_instance(creds, other, data["instance_id"]):
                    suggested = other
                    break
            except Exception:
                logger.warning("No se pudo buscar %s en %s", data["instance_id"], other, exc_info=True)
        msg = (f"La instancia {data['instance_id']} no existe en la región {data['region']} de la cuenta "
               f"{data['account_id']}. No se realizó ningún cambio.")
        if suggested:
            msg += f" Sí se encontró en {suggested}: selecciona esa región e inténtalo de nuevo."
        else:
            msg += " Verifica el ID de la instancia y la región."
        raise HttpError(404, msg, "INSTANCE_NOT_FOUND", **({"suggestedRegion": suggested} if suggested else {}))

    state = inst.get("State", {}).get("Name", "")
    if state in ("terminated", "shutting-down"):
        raise HttpError(409, f"La instancia {data['instance_id']} está en estado '{state}' y no se puede aislar.",
                        "INSTANCE_TERMINATED")


def isolate_instance(data: dict) -> dict:
    creds = sts.assume_role(
        RoleArn=f"arn:aws:iam::{data['account_id']}:role/{INVOKER_ROLE_NAME}",
        RoleSessionName=f"ec2-isolation-{data['instance_id']}",
        DurationSeconds=900,
    )["Credentials"]

    # Validacion previa: la instancia debe existir en esa region (404 claro en vez de AccessDenied)
    check_instance(data, creds)

    # Sin reintentos automaticos para no disparar el aislamiento dos veces
    member_lambda = _member_client("lambda", data["region"], creds,
                                   read_timeout=130, retries={"max_attempts": 0})
    try:
        response = member_lambda.invoke(
            FunctionName=ISOLATION_LAMBDA_NAME,
            InvocationType="RequestResponse",
            Payload=json.dumps({
                "instanceId": data["instance_id"],
                "source": data["trigger"],
                "findingType": data["finding_type"],
            }),
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        logger.error("Fallo invoke de %s en %s/%s (%s): %s", ISOLATION_LAMBDA_NAME, data["account_id"],
                     data["region"], code, exc)   # detalle solo a CloudWatch
        if code == "ResourceNotFoundException":
            raise HttpError(502, f"El servicio de aislamiento no está desplegado en la región "
                                 f"{data['region']} de la cuenta {data['account_id']}.", "LAMBDA_NOT_DEPLOYED")
        if code in ("AccessDeniedException", "AccessDenied"):
            raise HttpError(500, "Error de configuración de permisos del servicio de aislamiento. "
                                 "Contacta a Cloud Operations.", "CONFIG_ERROR")
        raise
    result = json.loads(response["Payload"].read())
    if "FunctionError" in response:
        raise RuntimeError(f"Fallo la Lambda de aislamiento: {result}")
    return result


# ---------------------------------------------------------------------------
# 4) NOTIFICACION Y RESPUESTA
# ---------------------------------------------------------------------------
def notify(subject: str, message) -> None:
    """Publica en SNS. message puede ser un texto ya formateado o un dict (se envia como JSON).
    El Subject de SNS debe ser ASCII (sin tildes) y de maximo 100 caracteres."""
    try:
        text = message if isinstance(message, str) else json.dumps(message, default=str, indent=2)
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject[:100], Message=text[:250000])
    except Exception:
        logger.exception("No se pudo publicar en SNS")


def _sg_cell(sgs) -> list:
    """Celda de Security Groups: una linea con el ID y otra con (nombre) para que la tabla no se ensanche."""
    lines = []
    for g in (sgs or []):
        lines.append(str(g.get("id", "?")))
        if g.get("name"):
            lines.append(f"({g['name']})")
    return lines or ["Ninguno"]


def _table(headers: list, rows: list) -> list:
    """Cuadro en texto plano con bordes (+---+ / |). Cada celda es una lista de lineas."""
    widths = [max(len(headers[i]), *(len(line) for r in rows for line in r[i])) for i in range(len(headers))]
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    fmt = lambda cells: "| " + " | ".join(c.ljust(w) for c, w in zip(cells, widths)) + " |"
    out = [sep, fmt(headers), sep]
    for r in rows:
        for k in range(max(len(c) for c in r)):
            out.append(fmt([c[k] if k < len(c) else "" for c in r]))
        out.append(sep)
    return out


def format_isolation_email(status: str, data: dict, result: dict, audit_saved: bool) -> str:
    """Cuerpo del correo a Seguridad Cloud: quien, cuando, por que, cuadro antes -> despues y todo lo realizado."""
    before = result.get("before") if isinstance(result.get("before"), dict) else {}
    after = result.get("after") if isinstance(result.get("after"), dict) else {}
    title = "EC2 AISLADA CORRECTAMENTE" if status == "ISOLATED" else "LA EC2 YA ESTABA AISLADA (sin cambios nuevos)"
    kv = lambda k, v: f"{k:<15}: {v}"
    now = datetime.now(LIMA)
    saludo = "Buenos días" if now.hour < 12 else ("Buenas tardes" if now.hour < 19 else "Buenas noches")
    where = f"{data.get('instance_id')} (cuenta {data.get('account_id')}, {data.get('region')})"
    if status == "ISOLATED":
        intro = (f"Se informa que se ejecutó el aislamiento de la instancia {where} a solicitud de "
                 f"{data.get('requested_by')}. A continuación se detalla lo realizado.")
    else:
        intro = (f"Se informa que {data.get('requested_by')} solicitó el aislamiento de la instancia {where}, "
                 "la cual ya se encontraba aislada. No se realizaron cambios nuevos.")
    L = [
        f"{saludo} a todos,", "", textwrap.fill(intro, 75), "", "",
        title, "=" * len(title), "",
        kv("Instancia", data.get("instance_id")),
        kv("Cuenta", data.get("account_id")),
        kv("Región", data.get("region")),
        kv("Solicitado por", data.get("requested_by")),
        kv("Motivo", data.get("reason")),
        kv("Fecha (Lima)", now.strftime("%d/%m/%Y %H:%M:%S")),
    ]

    # ---- Cuadro ANTES / DESPUES ----
    L += ["", "CAMBIOS EJECUTADOS (ANTES -> DESPUÉS)"]
    yn = lambda v: "Activada" if v else "Desactivada"
    if before or after:
        L += _table(["Elemento", "ANTES", "DESPUÉS"], [
            [["Security Groups"], _sg_cell(before.get("securityGroups")), _sg_cell(after.get("securityGroups"))],
            [["Instance profile"], [before.get("instanceProfile") or "Ninguno"], [after.get("instanceProfile") or "Ninguno"]],
            [["Prot. terminación"], [yn(before.get("terminationProtection"))], [yn(after.get("terminationProtection"))]],
            [["Auto Scaling Group"], [before.get("autoScalingGroup") or "-"], [after.get("autoScalingGroup") or "-"]],
        ])
    elif status == "ALREADY_ISOLATED":
        L += ["-" * 50, "La instancia ya estaba aislada: no se modificó nada en esta solicitud.", "-" * 50]
    else:
        L += ["-" * 50, "La Lambda de remediación no devolvió el detalle de antes/después.", "-" * 50]

    # ---- Todo lo realizado ----
    L += ["", "ACCIONES REALIZADAS", "-" * 50]
    if before or after:
        b_ids = [g.get("id") for g in before.get("securityGroups") or []]
        a_ids = [g.get("id") for g in after.get("securityGroups") or []]
        if set(b_ids) != set(a_ids):
            L.append(f"[OK] Security Groups reemplazados ({len(b_ids)} -> {len(a_ids)}): ahora solo {', '.join(a_ids) or 'ninguno'}")
        else:
            L.append("[--] Security Groups: sin cambios")
        b_p, a_p = before.get("instanceProfile") or "Ninguno", after.get("instanceProfile") or "Ninguno"
        L.append(f"[OK] Instance profile reemplazado: {b_p} -> {a_p}" if b_p != a_p else "[--] Instance profile: sin cambios")
        if after.get("terminationProtection"):
            L.append("[--] Protección contra terminación: ya estaba activada" if before.get("terminationProtection")
                     else "[OK] Protección contra terminación: activada")
        else:
            L.append("[--] Protección contra terminación: desactivada")
        asg = after.get("autoScalingGroup")
        L.append(f"[--] Auto Scaling Group: {asg} (sin cambios)" if asg else "[--] Auto Scaling Group: no pertenece a ninguno")
    snaps = result.get("snapshots") or []
    L.append(f"[OK] Snapshots EBS de evidencia creados: {', '.join(snaps)}" if snaps else "[--] Snapshots EBS: no se crearon nuevos")
    if result.get("isolationSg"):
        L.append(f"[OK] SG de aislamiento aplicado: {result['isolationSg']}")
    L.append("[OK] Solicitud registrada en la auditoría (DynamoDB)" if audit_saved
             else "[!!] NO se pudo guardar la auditoría (revisar CloudWatch Logs)")
    L += ["-" * 50, "[OK] = acción realizada   [--] = sin cambios   [!!] = requiere revisión"]
    return "\n".join(L)


def audit(event: dict, context, data: dict, status: str, result=None, error: str = "") -> bool:
    """Registra la solicitud en DynamoDB. Devuelve False si no se pudo guardar.
    PK = instance_id, SK = timestamp (ISO UTC): permite consultar el historial de una instancia."""
    if audit_table is None:
        logger.warning("AUDIT_TABLE no definida: no se registra auditoria")
        return False
    now = datetime.now(timezone.utc)
    identity = (event.get("requestContext") or {}).get("identity") or {}
    item = {
        "instance_id": data.get("instance_id") or "unknown",
        "timestamp": now.isoformat(timespec="milliseconds"),
        "timestamp_lima": now.astimezone(LIMA).isoformat(timespec="seconds"),
        "request_id": getattr(context, "aws_request_id", None) or str(uuid.uuid4()),
        "api_request_id": (event.get("requestContext") or {}).get("requestId", "-"),
        "status": status,                              # ISOLATED | ALREADY_ISOLATED | FAILED | DENIED | REJECTED
        "requested_by": data.get("requested_by") or get_caller(event) or "unknown",
        "source_ip": identity.get("sourceIp", "-"),
        "user_agent": str(identity.get("userAgent", "-"))[:300],
        "account_id": data.get("account_id", "-"),
        "region": data.get("region", "-"),
        "reason": data.get("reason", ""),
        "request_body": str(event.get("body", ""))[:4000],  # cuerpo tal como llego
        "result": json.dumps(result, default=str)[:20000] if result is not None else "",
        "error": error[:2000],
    }
    try:
        audit_table.put_item(Item=item)
        return True
    except Exception:
        logger.exception("No se pudo escribir la auditoria en DynamoDB")
        return False


# ---------------------------------------------------------------------------
# 4b) HISTORIAL (GET /history)
# ---------------------------------------------------------------------------
HISTORY_FIELDS = ("instance_id", "timestamp", "timestamp_lima", "status", "requested_by",
                  "account_id", "region", "reason", "request_id", "error")
MAX_SCAN_PAGES = 5  # tope de paginas del Scan (cada pagina <= 1 MB) para acotar costo y latencia


def _history_item(raw: dict) -> dict:
    """Devuelve solo los campos necesarios para la tabla (sin cuerpo de la solicitud ni IP)."""
    item = {k: raw.get(k, "") for k in HISTORY_FIELDS}
    try:
        result = json.loads(raw.get("result") or "{}")
    except (TypeError, ValueError):
        result = {}
    item["isolation_sg"] = result.get("isolationSg", "")
    item["snapshots"] = result.get("snapshots", [])
    # Antes/despues (registros anteriores a la remediacion v2 no los tienen: quedan vacios)
    item["before"] = result.get("before") if isinstance(result.get("before"), dict) else {}
    item["after"] = result.get("after") if isinstance(result.get("after"), dict) else {}
    return item


def get_history(event: dict) -> dict:
    caller = get_caller(event)
    if not caller:
        raise HttpError(403, "No se pudo identificar al usuario")
    if ALLOWED_USERS and caller not in ALLOWED_USERS:
        raise HttpError(403, "Usuario no autorizado")
    if audit_table is None:
        raise HttpError(503, "El historial no esta configurado (falta AUDIT_TABLE)")

    params = event.get("queryStringParameters") or {}
    term = str(params.get("instanceId", "")).strip().lower()
    try:
        limit = max(1, min(200, int(params.get("limit", 100))))
    except (TypeError, ValueError):
        limit = 100
    if term and not re.fullmatch(r"[i0-9a-f-]{1,19}", term):
        raise HttpError(400, "Filtro invalido: usa el ID de la instancia (o parte de el)")

    items = []
    if RE_INSTANCE.fullmatch(term):
        # ID completo: consulta exacta por clave (rapida y barata), mas reciente primero
        resp = audit_table.query(KeyConditionExpression=Key("instance_id").eq(term),
                                 ScanIndexForward=False, Limit=limit)
        items = resp.get("Items", [])
    else:
        kwargs = {}
        if term:
            if len(term) < 4:
                raise HttpError(400, "Escribe al menos 4 caracteres del ID")
            kwargs["FilterExpression"] = Attr("instance_id").contains(term)
        for _ in range(MAX_SCAN_PAGES):
            resp = audit_table.scan(**kwargs)
            items.extend(resp.get("Items", []))
            if "LastEvaluatedKey" not in resp:
                break
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
        items.sort(key=lambda i: i.get("timestamp", ""), reverse=True)
        items = items[:limit]

    return {"count": len(items), "canDelete": caller in ADMIN_USERS,
            "items": [_history_item(i) for i in items]}


def delete_history(event: dict) -> dict:
    """DELETE /history?instanceId=i-...&timestamp=<ISO UTC>: elimina UN registro. Solo ADMIN_USERS.
    La eliminacion queda en CloudWatch Logs y se avisa a Seguridad Cloud por SNS (con quien lo borro y que se borro)."""
    caller = get_caller(event)
    if not caller:
        raise HttpError(403, "No se pudo identificar al usuario")
    if ALLOWED_USERS and caller not in ALLOWED_USERS:
        raise HttpError(403, "Usuario no autorizado")
    if caller not in ADMIN_USERS:
        raise HttpError(403, "No tienes permiso para eliminar registros del historial")
    if audit_table is None:
        raise HttpError(503, "El historial no esta configurado (falta AUDIT_TABLE)")

    params = event.get("queryStringParameters") or {}
    iid = str(params.get("instanceId", "")).strip().lower()
    ts = str(params.get("timestamp", "")).strip()
    if not RE_INSTANCE.fullmatch(iid):
        raise HttpError(400, "instanceId invalido")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T[0-9:.]{8,16}(Z|[+-]\d{2}:\d{2})", ts):
        raise HttpError(400, "timestamp invalido")

    # ReturnValues=ALL_OLD: sabemos exactamente que se borro (y si no existia)
    resp = audit_table.delete_item(Key={"instance_id": iid, "timestamp": ts}, ReturnValues="ALL_OLD")
    old = resp.get("Attributes")
    if not old:
        raise HttpError(404, "El registro no existe (ya fue eliminado)")
    logger.warning("HISTORIAL: %s elimino el registro %s %s (estado %s, solicitado por %s, request %s)",
                   caller, iid, ts, old.get("status"), old.get("requested_by"), old.get("request_id"))
    notify("[SEC] Registro del historial ELIMINADO",
           {"deleted_by": caller, "instance_id": iid, "timestamp": ts, "status": old.get("status"),
            "requested_by": old.get("requested_by"), "account_id": old.get("account_id"),
            "region": old.get("region"), "request_id": old.get("request_id")})
    return {"deleted": True, "instance_id": iid, "timestamp": ts}


def respond(code: int, payload: dict) -> dict:
    """Respuesta HTTP con cabeceras CORS para la web."""
    return {
        "statusCode": code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": ALLOWED_ORIGIN or "null",
            "Vary": "Origin",
        },
        "body": json.dumps(payload, default=str),
    }


# ---------------------------------------------------------------------------
# 5) HANDLER
# ---------------------------------------------------------------------------
def lambda_handler(event, context):
    # Enrutado: GET /history consulta el historial; cualquier otra cosa es el flujo de aislamiento
    if str(event.get("httpMethod", "")).upper() == "GET" and str(event.get("path", "")).rstrip("/").endswith("/history"):
        try:
            return respond(200, get_history(event))
        except HttpError as exc:
            logger.warning("Historial rechazado (%s): %s", exc.code, exc)
            return respond(exc.code, {"error": str(exc)})
        except Exception as exc:
            logger.exception("Fallo la consulta del historial")
            return respond(500, {"error": "No se pudo consultar el historial"})

    if str(event.get("httpMethod", "")).upper() == "DELETE" and str(event.get("path", "")).rstrip("/").endswith("/history"):
        try:
            return respond(200, delete_history(event))
        except HttpError as exc:
            logger.warning("Eliminacion de historial rechazada (%s): %s", exc.code, exc)
            return respond(exc.code, {"error": str(exc)})
        except Exception:
            logger.exception("Fallo la eliminacion del historial")
            return respond(500, {"error": "No se pudo eliminar el registro"})

    data = {}
    try:
        data = parse_event(event)
        validate(data)
        logger.info("Aislando %s en %s por %s", data["instance_id"], data["account_id"], data["requested_by"])
        result = isolate_instance(data)
        status = "ALREADY_ISOLATED" if result.get("status") == "already-isolated" else "ISOLATED"
        saved = audit(event, context, data, status, result=result)
        subject = ("[SEC] EC2 aislada correctamente" if status == "ISOLATED" else "[SEC] EC2 ya estaba aislada")
        notify(f"{subject} - {data['instance_id']}", format_isolation_email(status, data, result, saved))
        return respond(200, {"status": "ISOLATED", "result": result})

    except HttpError as exc:
        # Solicitud rechazada (no se toco ninguna EC2)
        logger.warning("Solicitud rechazada (%s): %s", exc.code, exc)
        # 403 = sin permiso; 5xx = problema del servicio (no se aislo); resto = solicitud invalida/rechazada
        status = "DENIED" if exc.code == 403 else ("FAILED" if exc.code >= 500 else "REJECTED")
        saved = audit(event, context, data, status, error=str(exc))
        if exc.code == 403:
            notify("[SEC] Solicitud de aislamiento RECHAZADA",
                   {"status": status, "request": data or None, "error": str(exc),
                    "caller": get_caller(event), "audit_saved": saved})
        elif exc.code >= 500:
            notify("[SEC] FALLO aislamiento EC2",
                   {"status": status, "request": data or None, "error": str(exc),
                    "error_code": exc.error_code, "audit_saved": saved})
        payload = {"status": "FAILED" if exc.code >= 500 else "REJECTED",
                   "code": exc.error_code or None, "message": str(exc),
                   "result": {"error": str(exc)}}
        payload.update(exc.extra)
        return respond(exc.code, payload)

    except Exception as exc:
        logger.exception("Fallo el aislamiento")
        saved = audit(event, context, data, "FAILED", error=str(exc))
        notify("[SEC] FALLO aislamiento EC2",
               {"status": "FAILED", "request": data, "error": str(exc), "audit_saved": saved})
        return respond(500, {"status": "FAILED", "result": {"error": str(exc)}})
