# Deploy broker operations

The deploy broker intentionally cannot update its own Deployment. This avoids
giving an internet-facing request handler permission to replace its own code.
GitHub Actions also has no Kubernetes credentials.

## One-time bootstrap

1. Merge the broker implementation to `main`.
2. Run the **Build Deploy Broker Image** workflow. It publishes a
   `broker-<commit-sha>` tag and prints the image digest in the run summary.
3. Set `spec.template.spec.containers[name=broker].image` in
   `k8s/deploy-broker/deployment.yaml` to the printed digest
   (`ghcr.io/xdearboy/be-a.dev@sha256:...`) and commit the pin.
4. As a cluster administrator, apply the broker RBAC and workload:

   ```sh
   kubectl apply -f k8s/deploy-broker/rbac.yaml
   kubectl apply -f k8s/deploy-broker/deployment.yaml
   kubectl rollout status deployment/deploy-broker -n sites --timeout=120s
   ```

5. Confirm the ARC runner pods are in `arc-runners` and can resolve/reach
   `deploy-broker.sites.svc.cluster.local:8080`. Confirm broker egress to the
   Kubernetes API and GitHub OIDC JWKS works.
6. Only after both Actions workflows successfully deploy through the broker,
   remove the old runner RoleBindings/Roles:

   ```sh
   kubectl delete rolebinding be-a-dev-portal-deployer-binding -n sites
   kubectl delete role be-a-dev-portal-deployer -n sites
   kubectl delete rolebinding be-a-dev-zones-updater-binding -n platform
   kubectl delete role be-a-dev-zones-updater -n platform
   ```

   These resources are not Flux-managed in the current cluster, so deleting
   `k8s/rbac-runner.yaml` from this repository alone does not remove live RBAC.

## Broker upgrades

Run **Build Deploy Broker Image** for the source commit, update the deployment
image pin to the resulting immutable digest, and have a cluster
administrator apply the reviewed Deployment manifest. Do not let the broker
update its own Deployment and do not use a floating `latest` tag.

The portal and zone workflows are separate from broker upgrades: the broker
only accepts the two fixed operations and has no permission to mutate its own
Deployment.

The depixel broker uses the verified API endpoint `78.17.179.5:6443` rather
than the `kubernetes` Service VIP. On the broker's current control-plane node,
the Service can intermittently select the node's own API address and refuse
the connection. If the depixel API endpoint changes, update both
`K8S_API_URL` and the matching `/32` egress rule in the NetworkPolicy.

## Rollback

Revert the image pin to the previous known-good digest and have a
cluster administrator apply `k8s/deploy-broker/deployment.yaml`. The Actions
workflows should be paused during rollback if broker compatibility is in doubt.
