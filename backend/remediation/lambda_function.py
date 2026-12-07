"""
lambda-ec2-isolation-remediation  (cuenta miembro)  - Python 3.13

NOTA: esta es la version v1 (recuperada). El orquestador v7 espera ademas los campos
"before" / "after" en la respuesta (remediacion v2). Reemplazar este archivo por la
version v2 desplegada si se tiene.

Contiene una EC2 comprometida:
  1. Guarda el estado original (para poder revertir).
  2. Toma snapshots EBS (evidencia forense).
  3. Activa proteccion contra terminacion.
  4. Si esta en un Auto Scaling Group, la saca a Standby.
  5. Reemplaza los Security Groups de todas las ENIs por el SG de aislamiento.
  6. Reemplaza el instance profile por el deny-all.
  7. Etiqueta la instancia.
"""
import json
import logging
import os
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Nombre del INSTANCE PROFILE deny-all (variable de entorno DENY_ALL_PROFILE)
DENY_ALL_PROFILE = os.environ["DENY_ALL_PROFILE"]

# Clientes globales (region = la de la propia Lambda, donde esta la EC2)
ec2 = boto3.client("ec2")
autoscaling = boto3.client("autoscaling")
ssm = boto3.client("ssm")


def lambda_handler(event, context):
    instance_id = event["instanceId"]

    # 1) LEER LA INSTANCIA
    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}

    # Idempotencia: si ya fue aislada, no repetir (evita pisar el estado original guardado)
    if tags.get("Isolation") == "true":
        logger.info("%s ya estaba aislada", instance_id)
        return {"status": "already-isolated", "instanceId": instance_id}

    # 2) BUSCAR EL SG DE AISLAMIENTO (tag Purpose=isolation en la VPC de la instancia)
    #    Se hace ANTES de tocar nada: si no existe, falla sin dejar cambios a medias.
    sgs = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [instance["VpcId"]]},
        {"Name": "tag:Purpose", "Values": ["isolation"]},
    ])["SecurityGroups"]
    if not sgs:
        raise RuntimeError(f"No existe SG con tag Purpose=isolation en {instance['VpcId']}")
    isolation_sg = sgs[0]["GroupId"]

    # 3) GUARDAR EL ESTADO ORIGINAL EN SSM (permite revertir despues)
    enis = {n["NetworkInterfaceId"]: [g["GroupId"] for g in n["Groups"]]
            for n in instance["NetworkInterfaces"]}
    associations = ec2.describe_iam_instance_profile_associations(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}]
    )["IamInstanceProfileAssociations"]
    termination_protection = ec2.describe_instance_attribute(
        InstanceId=instance_id, Attribute="disableApiTermination"
    )["DisableApiTermination"]["Value"]
    asg_name = tags.get("aws:autoscaling:groupName")

    now = datetime.now(timezone.utc).isoformat()
    state = {
        "enis": enis,
        "profile": instance.get("IamInstanceProfile", {}).get("Arn"),
        "termProtection": termination_protection,
        "asg": asg_name,
        "source": event.get("source"),
        "finding": event.get("findingType"),
        "timestamp": now,
    }
    ssm.put_parameter(
        Name=f"/ec2-isolation/{instance_id}",
        Value=json.dumps(state), Type="String", Overwrite=True,
    )

    # 4) SNAPSHOTS EBS (evidencia forense, antes de cualquier limpieza)
    snapshots = []
    for mapping in instance.get("BlockDeviceMappings", []):
        if "Ebs" in mapping:
            snap = ec2.create_snapshot(
                VolumeId=mapping["Ebs"]["VolumeId"],
                Description=f"Forense - aislamiento {instance_id}",
                TagSpecifications=[{"ResourceType": "snapshot", "Tags": [
                    {"Key": "Name", "Value": f"snap-forense-{instance_id}"},
                    {"Key": "Purpose", "Value": "forensics"},
                    {"Key": "SourceInstance", "Value": instance_id},
                ]}],
            )
            snapshots.append(snap["SnapshotId"])

    # 5) PROTECCION CONTRA TERMINACION (que nadie borre la evidencia)
    ec2.modify_instance_attribute(InstanceId=instance_id, DisableApiTermination={"Value": True})

    # 6) AUTO SCALING: sacar de servicio sin que el ASG la reemplace/termine
    if asg_name:
        autoscaling.enter_standby(
            InstanceIds=[instance_id],
            AutoScalingGroupName=asg_name,
            ShouldDecrementDesiredCapacity=True,
        )

    # 7) AISLAR LA RED: SG de aislamiento en TODAS las ENIs
    for eni_id in enis:
        ec2.modify_network_interface_attribute(NetworkInterfaceId=eni_id, Groups=[isolation_sg])

    # 8) QUITAR PERMISOS AWS: reemplazar (o asociar) el instance profile deny-all
    if associations:
        ec2.replace_iam_instance_profile_association(
            AssociationId=associations[0]["AssociationId"],
            IamInstanceProfile={"Name": DENY_ALL_PROFILE},
        )
    else:
        ec2.associate_iam_instance_profile(
            InstanceId=instance_id, IamInstanceProfile={"Name": DENY_ALL_PROFILE}
        )

    # 9) ETIQUETAR LA INSTANCIA COMO AISLADA
    ec2.create_tags(Resources=[instance_id], Tags=[
        {"Key": "Isolation", "Value": "true"},
        {"Key": "IsolationDate", "Value": now},
        {"Key": "IsolationSource", "Value": str(event.get("source"))},
    ])

    logger.info("%s aislada. SG=%s snapshots=%s", instance_id, isolation_sg, snapshots)
    return {"status": "isolated", "instanceId": instance_id,
            "isolationSg": isolation_sg, "snapshots": snapshots}
