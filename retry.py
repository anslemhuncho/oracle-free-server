"""Keeps asking Oracle Cloud for the free FMD Detect server until it gets one.

Run by .github/workflows/retry.yml every 30 minutes. Each run:
  1. Stops if a free Arm server (VM.Standard.A1.Flex) already exists.
  2. Makes sure the network exists: fmd-detect-vcn with a public subnet that
     lets in SSH (22), HTTP (80) and HTTPS (443).
  3. Tries the Arm server (1 OCPU, 6 GB), then, if no 1 GB server exists yet,
     the 1 GB one (VM.Standard.E2.1.Micro). Both are Always Free.
"Out of capacity" is normal and ends the run quietly; any other error fails it.
"""
import hashlib
import os
import sys
import time

import oci
from cryptography.hazmat.primitives import serialization

ARM = "VM.Standard.A1.Flex"
MICRO = "VM.Standard.E2.1.Micro"
ARM_NAME = "fmd-detect-arm"
MICRO_NAME = "fmd-detect"
VCN_NAME = "fmd-detect-vcn"
LIVE = {"PROVISIONING", "STARTING", "RUNNING", "STOPPING", "STOPPED"}


def clean(name):
    """A setting with stray spaces, quotes or a 'name=' prefix copied along."""
    value = os.environ.get(name, "").strip().strip('"').strip("'").strip()
    if "=" in value.split("\n")[0] and not value.startswith("-----"):
        value = value.split("=", 1)[1].strip()
    return value


def check(cfg, key_text):
    """Says which setting is wrong, since Oracle only answers 'signature failed'."""
    problems = []
    if not cfg["user"].startswith("ocid1.user."):
        problems.append("OCI_USER_OCID should start with ocid1.user.")
    if not cfg["tenancy"].startswith("ocid1.tenancy."):
        problems.append("OCI_TENANCY_OCID should start with ocid1.tenancy.")
    if "BEGIN" not in key_text or "PRIVATE KEY" not in key_text:
        problems.append("OCI_PRIVATE_KEY should be the whole .pem file, BEGIN and END lines included.")
    else:
        try:
            key = serialization.load_pem_private_key(key_text.encode(), password=None)
            der = key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            digest = hashlib.md5(der).hexdigest()
            real = ":".join(digest[i:i + 2] for i in range(0, 32, 2))
            if real != cfg["fingerprint"].lower():
                problems.append(
                    "OCI_FINGERPRINT doesn't match OCI_PRIVATE_KEY. The key's fingerprint is "
                    f"{real}. Check that this is the key listed in Oracle under Tokens and "
                    "keys, and that the fingerprint secret is that one.")
        except ValueError as e:
            problems.append(f"OCI_PRIVATE_KEY couldn't be read as a key ({e}).")
    return problems


def config():
    key_text = clean("OCI_PRIVATE_KEY").replace("\\n", "\n").replace("\r", "")
    # Oracle's download ends with an extra "OCI_API_KEY" line after the key.
    if "-----END" in key_text:
        end = key_text.index("-----END")
        key_text = key_text[:key_text.index("-----", end + 8) + 5] + "\n"
    cfg = {
        "user": clean("OCI_USER_OCID"),
        "tenancy": clean("OCI_TENANCY_OCID"),
        "fingerprint": clean("OCI_FINGERPRINT").lower(),
        "key_content": key_text,
        "region": clean("OCI_REGION") or "af-johannesburg-1",
    }
    problems = check(cfg, key_text)
    if problems:
        for p in problems:
            say(p)
        sys.exit(1)
    oci.config.validate_config(cfg)
    return cfg


def output(name, value):
    """Passes a value to the workflow's later steps."""
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"{name}={value}\n")


def finished():
    """Tells the workflow to switch itself off."""
    output("done", "true")


def public_ip(compute, net, compartment, instance):
    """Waits for the new server to start, then reads its public IP. Empty if it takes too long."""
    try:
        oci.wait_until(compute, compute.get_instance(instance.id), "lifecycle_state", "RUNNING",
                       max_wait_seconds=420, max_interval_seconds=15)
        for attachment in compute.list_vnic_attachments(compartment, instance_id=instance.id).data:
            ip = net.get_vnic(attachment.vnic_id).data.public_ip
            if ip:
                return ip
    except Exception as e:  # The server exists either way; the IP is also in the console.
        say(f"Couldn't read the public IP yet ({e}).")
    return ""


def announce(compute, net, compartment, instance, shape):
    """Hands the workflow what it needs to open the "Oracle server created" issue."""
    ip = public_ip(compute, net, compartment, instance)
    say(f"Public IP: {ip or 'not ready yet, see the Oracle console'}")
    output("created_shape", shape)
    output("created_name", instance.display_name)
    output("created_ip", ip)


def say(msg):
    print(msg, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(msg + "\n\n")


def network(net, compartment):
    vcns = [v for v in net.list_vcns(compartment, display_name=VCN_NAME).data
            if v.lifecycle_state == "AVAILABLE"]
    if vcns:
        vcn = vcns[0]
    else:
        say("Creating the network fmd-detect-vcn.")
        vcn = net.create_vcn(oci.core.models.CreateVcnDetails(
            compartment_id=compartment, display_name=VCN_NAME,
            cidr_blocks=["10.0.0.0/16"], dns_label="fmddetect")).data
        oci.wait_until(net, net.get_vcn(vcn.id), "lifecycle_state", "AVAILABLE")

    gateways = net.list_internet_gateways(compartment, vcn_id=vcn.id).data
    if gateways:
        gateway = gateways[0]
    else:
        gateway = net.create_internet_gateway(oci.core.models.CreateInternetGatewayDetails(
            compartment_id=compartment, vcn_id=vcn.id, is_enabled=True,
            display_name="fmd-detect-gateway")).data

    route = net.get_route_table(vcn.default_route_table_id).data
    if not any(r.destination == "0.0.0.0/0" for r in route.route_rules):
        net.update_route_table(route.id, oci.core.models.UpdateRouteTableDetails(
            route_rules=route.route_rules + [oci.core.models.RouteRule(
                destination="0.0.0.0/0", destination_type="CIDR_BLOCK",
                network_entity_id=gateway.id)]))

    lists = net.list_security_lists(compartment, vcn_id=vcn.id,
                                    display_name="fmd-detect-web").data
    if lists:
        security = lists[0]
    else:
        def tcp(port):
            return oci.core.models.IngressSecurityRule(
                protocol="6", source="0.0.0.0/0",
                tcp_options=oci.core.models.TcpOptions(
                    destination_port_range=oci.core.models.PortRange(min=port, max=port)))
        security = net.create_security_list(oci.core.models.CreateSecurityListDetails(
            compartment_id=compartment, vcn_id=vcn.id, display_name="fmd-detect-web",
            ingress_security_rules=[tcp(22), tcp(80), tcp(443)],
            egress_security_rules=[oci.core.models.EgressSecurityRule(
                protocol="all", destination="0.0.0.0/0")])).data

    subnets = [s for s in net.list_subnets(compartment, vcn_id=vcn.id).data
               if s.lifecycle_state == "AVAILABLE"]
    if subnets:
        return subnets[0]
    say("Creating the public subnet.")
    subnet = net.create_subnet(oci.core.models.CreateSubnetDetails(
        compartment_id=compartment, vcn_id=vcn.id, cidr_block="10.0.0.0/24",
        display_name="fmd-detect-public", dns_label="public",
        route_table_id=vcn.default_route_table_id,
        security_list_ids=[security.id],
        prohibit_public_ip_on_vnic=False)).data
    oci.wait_until(net, net.get_subnet(subnet.id), "lifecycle_state", "AVAILABLE")
    return subnet


def ubuntu(compute, compartment, shape):
    images = compute.list_images(
        compartment, operating_system="Canonical Ubuntu", operating_system_version="24.04",
        shape=shape, sort_by="TIMECREATED", sort_order="DESC").data
    images = [i for i in images if "Minimal" not in i.display_name]
    if not images:
        raise RuntimeError(f"No Ubuntu 24.04 image for {shape}")
    return images[0]


def launch(compute, compartment, domain, subnet, shape, name, ssh_key):
    details = oci.core.models.LaunchInstanceDetails(
        compartment_id=compartment, availability_domain=domain, display_name=name,
        shape=shape,
        source_details=oci.core.models.InstanceSourceViaImageDetails(
            image_id=ubuntu(compute, compartment, shape).id),
        create_vnic_details=oci.core.models.CreateVnicDetails(
            subnet_id=subnet.id, assign_public_ip=True),
        metadata={"ssh_authorized_keys": ssh_key})
    if shape == ARM:
        details.shape_config = oci.core.models.LaunchInstanceShapeConfigDetails(
            ocpus=1, memory_in_gbs=6)
    try:
        instance = compute.launch_instance(details).data
    except oci.exceptions.ServiceError as e:
        if e.status == 500 and "capacity" in (e.message or "").lower():
            say(f"{shape}: Oracle is out of capacity. Trying again next run.")
            return None
        if e.status == 429:
            say(f"{shape}: Oracle asked us to slow down. Trying again next run.")
            return None
        if e.code == "LimitExceeded":
            say(f"{shape}: Oracle says the free limit is used up ({e.message}).")
            return None
        raise
    say(f"Created {name} ({shape}). It takes a minute or two to start; "
        "its public IP is on the instance page in the Oracle console.")
    return instance


def main():
    cfg = config()
    compartment = cfg["tenancy"]
    ssh_key = os.environ["SSH_PUBLIC_KEY"].strip()
    compute = oci.core.ComputeClient(cfg)
    net = oci.core.VirtualNetworkClient(cfg)
    identity = oci.identity.IdentityClient(cfg)

    try:
        instances = [i for i in compute.list_instances(compartment).data
                     if i.lifecycle_state in LIVE]
    except oci.exceptions.ServiceError as e:
        if e.status == 401:
            say("Oracle didn't accept the API key. The settings look well formed, so check "
                "that OCI_USER_OCID is the user the key was added to and OCI_TENANCY_OCID "
                "is the tenancy. A key added in the last few minutes can also take a "
                "moment to work.")
            return 1
        raise
    have = {i.shape for i in instances}
    if ARM in have:
        say("The free Arm server already exists. Switching this workflow off.")
        finished()
        return 0

    domain = identity.list_availability_domains(compartment).data[0].name
    subnet = network(net, compartment)

    arm = launch(compute, compartment, domain, subnet, ARM, ARM_NAME, ssh_key)
    if arm:
        announce(compute, net, compartment, arm, ARM)
        finished()
        return 0
    if MICRO not in have:
        time.sleep(60)  # Oracle limits how fast an account may ask for servers
        micro = launch(compute, compartment, domain, subnet, MICRO, MICRO_NAME, ssh_key)
        if micro:
            announce(compute, net, compartment, micro, MICRO)
    else:
        say("The 1 GB server already exists; still waiting for an Arm one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
