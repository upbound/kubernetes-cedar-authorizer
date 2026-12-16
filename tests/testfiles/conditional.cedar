// Conditions on the request body and on the stored object: secret.type, and the keys of configmap.data.

// Create a secret of type Opaque.
permit(
    principal is k8s::User,
    action == k8s::Action::"create",
    resource is core::secrets
) when {
    principal.groups.contains("writers") &&
    resource has request.v1.type &&
    resource.request.v1.type == "Opaque"
};

// Update a secret only when the stored object has type Opaque.
permit(
    principal is k8s::User,
    action == k8s::Action::"update",
    resource is core::secrets
) when {
    principal.groups.contains("writers") &&
    resource has stored.v1.type &&
    resource.stored.v1.type == "Opaque"
};

// Delete a secret only when the stored object is not of type basic-auth.
permit(
    principal is k8s::User,
    action == k8s::Action::"delete",
    resource is core::secrets
) when {
    principal.groups.contains("writers") &&
    resource has stored.v1.type &&
    resource.stored.v1.type != "kubernetes.io/basic-auth"
};

// Create a configmap when its data has the key team equal to the user name.
permit(
    principal is k8s::User,
    action == k8s::Action::"create",
    resource is core::configmaps
) when {
    principal.groups.contains("writers") &&
    resource has request.v1.data &&
    resource.request.v1.data.hasTag("team") &&
    resource.request.v1.data.getTag("team") == principal.username
};

// Create a configmap whose data has the key danger, and then forbid it below.
permit(
    principal is k8s::User,
    action == k8s::Action::"create",
    resource is core::configmaps
) when {
    principal.groups.contains("writers") &&
    resource has request.v1.data &&
    resource.request.v1.data.hasTag("danger")
};

forbid(
    principal is k8s::User,
    action == k8s::Action::"create",
    resource is core::configmaps
) when {
    resource has request.v1.data &&
    resource.request.v1.data.hasTag("danger") &&
    resource.request.v1.data.getTag("danger") == "1"
};
