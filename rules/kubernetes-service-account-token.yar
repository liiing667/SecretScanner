rule secret_scanner_kubernetes_service_account_token {
    meta:
        description = "Detects Kubernetes service account token JWTs in mounted token files and manifests"
        author = "threatmapper.org"
        rule_name = "Kubernetes service account token"
        severity = "high"

    strings:
        $jwt = /eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}/
        $k8s_claim = "kubernetes.io/serviceaccount" base64
        $k8s_iss = "kubernetes/serviceaccount" base64
        $k8s_bound = "kubernetes.io" base64
        $k8s_sub = "system:serviceaccount:" base64

    condition:
        $jwt and any of ($k8s_*)
}
