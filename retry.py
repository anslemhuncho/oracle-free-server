"""Keeps asking Oracle Cloud for the free FMD Detect server until it gets one.

Run by .github/workflows/retry.yml every 30 minutes. Each run:
  1. Stops if a free Arm server (VM.Standard.A1.Flex) already exists.
  2. Makes sure the network exists: fmd-detect-vcn with a public subnet that
     lets in SSH (22), HTTP (80) and HTTPS (443).
  3. Tries the Arm server (1 OCPU, 6 GB), then, if no 1 GB server exists yet,
     the 1 GB one (VM.Standard.E2.1.Micro). Both are Always Free.
"Out of capacity" is normal and ends the run quietly; any other error fails it.
"""
import os
import sys

import oci

ARM = "VM.Standard.A1.Flex"
MICRO = "VM.Standard.E2.1.Micro"
ARM_NAME = "fmd-detect-arm"
MICRO_NAME = "fmd-detect"
VCN_NAME = "fmd-detect-vcn"
LIVE = {"PROVISIONING", "STARTING", "RUNNING", "STOPPING", "STOPPED"}


def config():
    cfg = {
        "user": os.environ["OCI_USER_OCID"],
        "tenancy": os.environ["OCI_TENANCY_OCID"],
        "fingerprint": os.environ["OCI_FINGERPRINT"],
        "key_content": os.environ["OCI_PRIVATE_KEY"],
        "region": os.environ.get("OCI_REGION") or "af-johannesburg-1",
    }
    oci.config.validate_config(cfg)
    return cfg


def finished():
    """Tells the workflow to switch itself off."""
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write("done=true\n")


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

    instances = [i for i in compute.list_instances(compartment).data
                 if i.lifecycle_state in LIVE]
    have = {i.shape for i in instances}
    if ARM in have:
        say("The free Arm server already exists. Switching this workflow off.")
        finished()
        return 0

    domain = identity.list_availability_domains(compartment).data[0].name
    subnet = network(net, compartment)

    if launch(compute, compartment, domain, subnet, ARM, ARM_NAME, ssh_key):
        finished()
        return 0
    if MICRO not in have:
        launch(compute, compartment, domain, subnet, MICRO, MICRO_NAME, ssh_key)
    else:
        say("The 1 GB server already exists; still waiting for an Arm one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
