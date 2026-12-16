@name("Demo secret write policy")
permit (
    principal is k8s::User,
    action in [k8s::Action::"create", k8s::Action::"update"],
    resource is core::secrets
) when {
    principal.username == "e2e-alice" &&
    resource has request.v1.type &&
    resource.request.v1.type == "kubernetes.io/basic-auth"
};

@name("Demo secret read policy")
permit (
    principal is k8s::User,
    action in [k8s::Action::"list", k8s::Action::"watch"],
    resource is core::secrets
) when {
    principal.username == "e2e-alice" &&
    resource has stored.v1.type &&
    resource.stored.v1.type == "kubernetes.io/basic-auth"
};

@name("Demo configmap write policy")
permit (
    principal is k8s::User,
    action == k8s::Action::"create",
    resource is core::configmaps
) when {
    principal.username == "e2e-alice" &&
    resource has request.metadata.labels &&
    resource.request.metadata.labels.hasTag("owner") &&
    resource.request.metadata.labels.getTag("owner") == principal.username
};

@name("Demo configmap read policy")
permit (
    principal is k8s::User,
    action in [k8s::Action::"list", k8s::Action::"watch"],
    resource is core::configmaps
) when {
    principal.username == "e2e-alice" &&
    resource has stored.metadata.labels &&
    resource.stored.metadata.labels.hasTag("owner") &&
    resource.stored.metadata.labels.getTag("owner") == principal.username
};

// temporary hack to get around slow authorization on reads. 
// The CEL environment is slow to create on each request and times out on
// internal CRD list requests.
permit (
    principal is k8s::User,
    action == k8s::Action::"list",
    resource is io::k8s::apiextensions::customresourcedefinitions
) when {
    principal.groups.contains("system:authenticated")
};