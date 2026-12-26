"""Declarative output-kind metadata for installed Runtime V3 capabilities."""

from __future__ import annotations

from agent.tools.capability_packs import CapabilityPack


CAPABILITY_OUTPUT_KINDS: dict[str, tuple[str, ...]] = {
    "adversarial.command.run": ("process",),
    "adversarial.callback.listener": ("adversarial_callback",),
    "adversarial.telemetry.socket": ("adversarial_telemetry",),
    "adversarial.telemetry.tail": ("adversarial_telemetry",),
    "adversarial.telemetry.timeline": ("forensics_timeline",),
    "adversarial.telemetry.jsonl": ("adversarial_telemetry",),
    "api.openapi.diff": ("api_openapi_diff",),
    "api.asyncapi.inspect": ("api_asyncapi",),
    "api.grpc.proto.inspect": ("api_grpc_proto",),
    "api.graphql.inspect": ("api_graphql_schema",),
    "api.schema.inspect": ("api_schema",),
    "api.websocket.receive": ("api_websocket_transcript",),
    "api.websocket.exchange": ("api_websocket_transcript",),
    "api.grpc.health": ("api_grpc_health",),
    "api.grpc.invoke": ("api_grpc_response",),
    "binary.pe.inspect": ("binary_pe",),
    "binary.macho.inspect": ("binary_macho",),
    "pwn.pattern.generate": ("pwn_pattern",),
    "pwn.rop.gadgets": ("rop_gadgets",),
    "pwn.process.run": ("process",),
    "binary.inspect": ("binary_summary",),
    "binary.strings": ("binary_strings",),
    "binary.disassemble": ("binary_disassembly",),
    "binary.symbols": ("binary_symbols",),
    "binary.security": ("binary_security",),
    "network.tunnel.forward": ("network_tunnel",),
    "cloud.cli.run": ("cloud_cli",),
    "cloud.iam.policy.analyze": ("iam_policy",),
    "cloud.k8s.manifest.inspect": ("k8s_manifests",),
    "cloud.terraform.inspect": ("cloud_terraform",),
    "cloud.readonly.inventory": ("cloud_inventory",),
    "cloud.iam.relationship.analyze": ("cloud_iam_relationships",),
    "cloud.exposure.graph": ("cloud_exposure_graph",),
    "container.dockerfile.inspect": ("container_dockerfile",),
    "container.compose.inspect": ("container_compose",),
    "crypto.transform": ("crypto_result",),
    "crypto.number_theory": ("number_theory_result",),
    "crypto.rsa.inspect": ("crypto_rsa_analysis",),
    "crypto.hash.identify": ("crypto_hash_analysis",),
    "crypto.classical.analyze": ("crypto_classical_analysis",),
    "crypto.xor.analyze": ("crypto_xor_analysis",),
    "crypto.z3.solve": ("crypto_z3_result",),
    "crypto.sage.factor": ("crypto_sage_factorization",),
    "ctf.archive.list": ("archive_listing",),
    "ctf.flag.scan": ("flag_candidates",),
    "shell.exec": ("shell_result",),
    "exec.process.run": ("process_result",),
    "whitebox.file.read": ("source_file",),
    "python.execute": ("python_result",),
    "quickjs.execute": ("quickjs_result",),
    "workspace.git.status": ("workspace.git.status",),
    "workspace.git.log": ("workspace.git.log",),
    "workspace.git.show": ("workspace.git.show",),
    "workspace.git.diff": ("workspace.git.diff",),
    "workspace.git.clone": ("workspace.git.clone",),
    "workspace.git.pull": ("workspace.git.pull",),
    "forensics.inspect": ("forensics_summary",),
    "forensics.metadata": ("forensics_metadata",),
    "forensics.pcap.summary": ("forensics_pcap_summary",),
    "forensics.volatility.inspect": ("forensics_volatility_export",),
    "forensics.registry.reg.inspect": ("forensics_registry_export",),
    "forensics.browser.history.inspect": ("forensics_browser_history",),
    "forensics.disk.layout.inspect": ("forensics_disk_layout",),
    "forensics.sqlite.inspect": ("forensics_sqlite",),
    "forensics.timeline": ("forensics_timeline",),
    "host.process.run": ("process",),
    "ad.identity.analyze": ("ad_identities",),
    "ad.ldap.ldif.inspect": ("ad_ldif_directory",),
    "ad.ldap.query": ("ad_ldap_query",),
    "ad.smb.negotiate.inspect": ("ad_smb_negotiate",),
    "ad.kerberos.preflight.inspect": ("ad_kerberos_preflight",),
    "ad.winrm.identify": ("ad_winrm_identify",),
    "host.linux.config.inspect": ("host_linux_baseline",),
    "mobile.apk.inspect": ("mobile_apk",),
    "mobile.apk.decompile": ("mobile_decompilation",),
    "osint.http.read": ("osint_http_response",),
    "osint.entity.extract": ("osint_entities",),
    "osint.source.profile": ("osint_source_profile",),
    "osint.source.correlate": ("osint_correlation",),
    "osint.source.registry.lookup": ("osint_source_registry",),
    "pwn.core.inspect": ("pwn_elf_core",),
    "pwn.libc.inspect": ("pwn_heap_surface",),
    "pwn.process.session": ("pwn_process_session",),
    "recon.dns.resolve": ("dns_records",),
    "recon.rdap.lookup": ("recon_rdap_record",),
    "recon.asn.inspect": ("recon_asn_record",),
    "recon.nmap.scan": ("recon_nmap_xml",),
    "recon.tls.inspect": ("tls_certificate",),
    "recon.dns.reverse": ("dns_reverse",),
    "recon.network.expand": ("network_expansion",),
    "recon.tcp.probe": ("tcp_probe",),
    "recon.http.probe": ("osint_http_response",),
    "recon.nmap.xml.inspect": ("recon_nmap_xml",),
    "repair.file.write": ("workspace_file",),
    "repair.file.replace": ("workspace_patch",),
    "repair.patch.apply": ("workspace_patch",),
    "repair.test.run": ("repair_test",),
    "reverse.ghidra.decompile": ("binary_decompilation",),
    "repair.junit.inspect": ("repair_junit_evidence",),
    "repair.project.inspect": ("project_build_graph",),
    "supply_chain.lock.inspect": ("dependency_lock_inventory",),
    "supply_chain.sbom.inspect": ("supply_chain_sbom",),
    "supply_chain.entity.project": ("supply_chain_entities",),
    "supply_chain.relation.dependsOn": ("supply_chain_relations",),
    "supply_chain.build.provenance": ("supply_chain_build_provenance",),
    "vuln.sarif.inspect": ("vuln_sarif_report",),
    "vuln.afl.fuzz": ("vuln_fuzz_run",),
    "vuln.semgrep.scan": ("vuln_sarif_report",),
    "supply_chain.osv.inspect": ("supply_chain_osv_records",),
    "discovery.source.index": ("source_index",),
    "discovery.source.search": ("source_search",),
    "discovery.patch.diff": ("patch_diff",),
    "web.http.request": ("http_response",),
    "api.http.request": ("http_response",),
    "web.session.login": ("web_session",),
    "web.browser.inspect": ("browser",),
    "web.browser.evaluate": ("browser",),
    "web.browser.interact": ("browser",),
    "discovery.source.graph": ("source_graph",),
    "assessment.plan.propose": ("assessment_plan_proposal",),
}


def apply_capability_output_kinds(pack: CapabilityPack) -> CapabilityPack:
    """Fill missing output metadata without overriding explicit adapter declarations."""

    capabilities = tuple(
        capability
        if capability.output_kinds
        else capability.model_copy(
            update={
                "output_kinds": CAPABILITY_OUTPUT_KINDS.get(
                    capability.capability_id,
                    ("structured_observation",),
                )
            }
        )
        for capability in pack.definition.capabilities
    )
    definition = pack.definition.model_copy(update={"capabilities": capabilities})
    return CapabilityPack(
        definition=definition,
        handlers=pack.handlers,
        capability_handlers=pack.capability_handlers,
        cleanup=pack.cleanup,
    )


__all__ = ["CAPABILITY_OUTPUT_KINDS", "apply_capability_output_kinds"]
