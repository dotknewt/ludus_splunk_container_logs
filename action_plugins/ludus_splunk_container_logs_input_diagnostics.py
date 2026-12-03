"""Value-free controller diagnostics for shared HEC input validation."""

from ansible.playbook.conditional import Conditional
from ansible.plugins.action import ActionBase


EVALUATION_ERROR = "evaluation_error"

CONDITION_CATALOGUE = (
    ("owner_id_type", "ludus_splunk_container_logs_owner_id is string"),
    ("owner_id_nonempty", "ludus_splunk_container_logs_owner_id | length > 0"),
    ("owner_id_pattern", "ludus_splunk_container_logs_owner_id is match('^[A-Za-z0-9][A-Za-z0-9._-]*$')"),
    ("hec_endpoint_type", "ludus_splunk_container_logs_hec_endpoint is string"),
    ("hec_endpoint_nonempty", "ludus_splunk_container_logs_hec_endpoint | length > 0"),
    ("hec_endpoint_hostname", "ludus_splunk_container_logs_hec_endpoint | urlsplit('hostname') | length > 0"),
    ("hec_endpoint_path", "ludus_splunk_container_logs_hec_endpoint | urlsplit('path') == '/services/collector/event'"),
    ("hec_endpoint_no_query", "ludus_splunk_container_logs_hec_endpoint | urlsplit('query') | length == 0"),
    ("hec_endpoint_no_fragment", "ludus_splunk_container_logs_hec_endpoint | urlsplit('fragment') | length == 0"),
    ("hec_endpoint_no_username", "ludus_splunk_container_logs_hec_endpoint | urlsplit('username') is none"),
    ("hec_endpoint_no_password", "ludus_splunk_container_logs_hec_endpoint | urlsplit('password') is none"),
    ("hec_endpoint_scheme", "ludus_splunk_container_logs_hec_endpoint.startswith('https://') or (ludus_splunk_container_logs_hec_endpoint.startswith('http://') and ludus_splunk_container_logs_allow_insecure_http)"),
    ("hec_index_type", "ludus_splunk_container_logs_hec_index is string"),
    ("hec_index_nonempty", "ludus_splunk_container_logs_hec_index | length > 0"),
    ("hec_token_type", "ludus_splunk_container_logs_hec_token is string"),
    ("hec_token_or_secret", "ludus_splunk_container_logs_hec_token | length > 0 or (ludus_splunk_container_logs_mode == 'kubernetes' and ludus_splunk_container_logs_k8s_existing_secret | length > 0)"),
    ("tls_verify_boolean", "ludus_splunk_container_logs_tls_verify is boolean"),
    ("allow_insecure_http_boolean", "ludus_splunk_container_logs_allow_insecure_http is boolean"),
    ("ca_file_type", "ludus_splunk_container_logs_ca_file is string"),
    ("start_at_allowed", "ludus_splunk_container_logs_start_at in ['end', 'beginning']"),
    ("queue_size_valid", "(ludus_splunk_container_logs_queue_size | splunk_container_queue_size) is integer"),
    ("queue_disk_valid", "(ludus_splunk_container_logs_queue_max_disk_mib | splunk_container_queue_disk_mib) is integer"),
    ("collector_url_for_docker", "ludus_splunk_container_logs_mode != 'docker' or (ludus_splunk_container_logs_collector_url is string and ludus_splunk_container_logs_collector_url.startswith('https://'))"),
)

KUBERNETES_CONDITION_CATALOGUE = (
    ("kubeconfig_string", "ludus_splunk_container_logs_kubeconfig is string"),
    ("kubeconfig_nonempty", "ludus_splunk_container_logs_kubeconfig | length > 0"),
    ("kube_context_string", "ludus_splunk_container_logs_kube_context is string"),
    ("kube_context_nonempty", "ludus_splunk_container_logs_kube_context | length > 0"),
    ("cluster_name_string", "ludus_splunk_container_logs_k8s_cluster_name is string"),
    ("cluster_name_nonempty", "ludus_splunk_container_logs_k8s_cluster_name | length > 0"),
    ("namespace_dns_label", "ludus_splunk_container_logs_k8s_namespace is match('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')"),
    ("release_dns_label", "ludus_splunk_container_logs_k8s_release is match('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')"),
    ("existing_secret_string", "ludus_splunk_container_logs_k8s_existing_secret is string"),
    ("existing_secret_empty_or_name", "ludus_splunk_container_logs_k8s_existing_secret | length == 0 or ludus_splunk_container_logs_k8s_existing_secret is match('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')"),
    ("secret_excludes_token", "ludus_splunk_container_logs_k8s_existing_secret | length == 0 or ludus_splunk_container_logs_hec_token | length == 0"),
    ("secret_excludes_ca_file", "ludus_splunk_container_logs_k8s_existing_secret | length == 0 or ludus_splunk_container_logs_ca_file | length == 0"),
    ("node_selector_mapping", "ludus_splunk_container_logs_k8s_node_selector is mapping"),
    ("node_selector_nonempty", "ludus_splunk_container_logs_k8s_node_selector | length > 0"),
    ("node_selector_os_linux", "ludus_splunk_container_logs_k8s_node_selector.get('kubernetes.io/os', 'linux') == 'linux'"),
    ("node_selector_arch_amd64", "ludus_splunk_container_logs_k8s_node_selector.get('kubernetes.io/arch', 'amd64') == 'amd64'"),
    ("tolerations_sequence", "ludus_splunk_container_logs_k8s_tolerations is sequence"),
    ("tolerations_not_string", "ludus_splunk_container_logs_k8s_tolerations is not string"),
    ("log_paths_sequence", "ludus_splunk_container_logs_k8s_log_paths is sequence"),
    ("log_paths_not_string", "ludus_splunk_container_logs_k8s_log_paths is not string"),
    ("log_paths_nonempty", "ludus_splunk_container_logs_k8s_log_paths | length > 0"),
    ("log_paths_unique", "ludus_splunk_container_logs_k8s_log_paths | unique | length == ludus_splunk_container_logs_k8s_log_paths | length"),
    ("log_paths_include_pods", "'/var/log/pods' in ludus_splunk_container_logs_k8s_log_paths"),
    ("log_paths_supported_roots", "ludus_splunk_container_logs_k8s_log_paths | difference(['/var/log/pods', '/var/log/containers']) | length == 0"),
    ("persistent_paths_valid", "[ludus_splunk_container_logs_k8s_checkpoint_path, ludus_splunk_container_logs_k8s_queue_path] | splunk_k8s_persistent_paths_valid"),
    ("chart_url_string", "ludus_splunk_container_logs_chart_url is string"),
    ("chart_url_https", "ludus_splunk_container_logs_chart_url.startswith('https://')"),
)

TYPE_VARIABLES = (
    "ludus_splunk_container_logs_owner_id",
    "ludus_splunk_container_logs_hec_endpoint",
    "ludus_splunk_container_logs_hec_index",
    "ludus_splunk_container_logs_hec_token",
    "ludus_splunk_container_logs_mode",
    "ludus_splunk_container_logs_k8s_existing_secret",
    "ludus_splunk_container_logs_tls_verify",
    "ludus_splunk_container_logs_allow_insecure_http",
    "ludus_splunk_container_logs_ca_file",
    "ludus_splunk_container_logs_start_at",
    "ludus_splunk_container_logs_queue_size",
    "ludus_splunk_container_logs_queue_max_disk_mib",
    "ludus_splunk_container_logs_collector_url",
)

KUBERNETES_TYPE_VARIABLES = (
    "ludus_splunk_container_logs_kubeconfig",
    "ludus_splunk_container_logs_kube_context",
    "ludus_splunk_container_logs_k8s_cluster_name",
    "ludus_splunk_container_logs_k8s_namespace",
    "ludus_splunk_container_logs_k8s_release",
    "ludus_splunk_container_logs_k8s_existing_secret",
    "ludus_splunk_container_logs_hec_token",
    "ludus_splunk_container_logs_ca_file",
    "ludus_splunk_container_logs_k8s_node_selector",
    "ludus_splunk_container_logs_k8s_tolerations",
    "ludus_splunk_container_logs_k8s_log_paths",
    "ludus_splunk_container_logs_k8s_checkpoint_path",
    "ludus_splunk_container_logs_k8s_queue_path",
    "ludus_splunk_container_logs_chart_url",
)

TYPE_CODES = {
    "str": "text",
    "AnsibleUnsafeText": "unsafe_text",
    "AnsibleUnicode": "unicode_text",
    "bool": "boolean",
    "int": "integer",
    "float": "float",
    "list": "list",
    "dict": "mapping",
    "NoneType": "null",
    "tuple": "tuple",
    "set": "set",
    "AnsibleSequence": "sequence",
    "AnsibleMapping": "mapping",
    "AnsibleVaultEncryptedUnicode": "vault_text",
    "AnsibleUndefined": "undefined",
}


class ActionModule(ActionBase):
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        args = self._task.args
        if args == {}:
            catalogue = CONDITION_CATALOGUE
            type_variables = TYPE_VARIABLES
        elif args == {"contract": "kubernetes"}:
            catalogue = KUBERNETES_CONDITION_CATALOGUE
            type_variables = KUBERNETES_TYPE_VARIABLES
        else:
            return {"failed": True, "msg": EVALUATION_ERROR}

        if task_vars is None:
            return {"failed": True, "msg": EVALUATION_ERROR}

        predicate_rows = []
        for name, expression in catalogue:
            try:
                conditional = Conditional(loader=self._loader)
                conditional.when = [expression]
                result = conditional.evaluate_conditional(
                    templar=self._templar,
                    all_vars=task_vars,
                )
                if type(result) is not bool:
                    result = EVALUATION_ERROR
            except Exception:
                result = EVALUATION_ERROR

            predicate_rows.append({
                "name": name,
                "result": result,
            })

        input_type_rows = []
        templar = self._templar
        previous_variables = templar.available_variables
        try:
            templar.available_variables = task_vars
            for variable in type_variables:
                expression = "{{ " + variable + " | type_debug }}"
                try:
                    detected_type = templar.template(expression)
                    code = TYPE_CODES.get(detected_type, "other")
                except Exception:
                    code = EVALUATION_ERROR
                input_type_rows.append({"name": variable, "type": code})
        finally:
            templar.available_variables = previous_variables

        return {
            "changed": False,
            "report": {
                "predicates": predicate_rows,
                "input_types": input_type_rows,
            },
        }
