# Glossary

This glossary lists the terms of Konstapel. Use one term for one thing in all documents. Write technical names exactly as shown, with the same capital letters.

This glossary is a project document. It is not part of ASD-STE100, and it is not the official ASD-STE100 dictionary. ASD publishes the official specification and dictionary. The terms, the column "Do not write" and the section [Words to avoid](#words-to-avoid) are conventions of this project. They help the authors to use one term for one thing.

The project writes its documentation in the style of ASD-STE100 Simplified Technical English. A reviewer checks the text against the official specification and dictionary. The project linter checks only some structural rules. A text that uses this glossary is not shown to conform to ASD-STE100.

## Konstapel API resources

All resources are in the API group `compliance.erenius.io`.

| Name | Meaning |
| --- | --- |
| `ComplianceProfile` | A cluster-scoped resource. It pins the content of one policy bundle by digest. It holds the logical policy settings. |
| `ComplianceBinding` | A cluster-scoped resource. It applies one `ComplianceProfile` to the namespaces that its selector matches, in Audit or Deny mode. |
| `ComplianceException` | A time-limited exception. A namespace team creates it for itself. The central rules of the platform decide which checks allow it. |
| `AssessmentRun` | The durable record of one assessment. It holds the status of the run and of its publication. |
| `AssessmentRequest` | An on-demand assessment. An application team requests it for its own namespace. |
| `AssessmentProvider` | The registration of one external provider. An administrator owns it. |
| `EvidenceDestination` | A cluster-scoped resource that the platform manages. It names the S3 storage where packages are published. It also holds the signing policy. |
| `EvidenceAttachment` | A supporting document that the platform registers for selected assessments. |
| `EvidenceSigningRequest` | A request to the controller to finish the signed publication of a run that ended with `SigningFailed`. |

Status and reason codes, such as `ContentUnavailable` and `CaptureLost`, are technical names. The names of files, fields, bundles, commands and OpenSpec changes are technical names too. Write them in code format. Do not change them.

## Konstapel terms

| Term | Meaning | Do not write |
| --- | --- | --- |
| controller | The Konstapel program that reconciles the resources, delivers policies, collects and evaluates evidence, and publishes packages. It is one Deployment with leader election. | operator, manager |
| download service | The Konstapel program that serves authorized downloads of packages. It is a separate Deployment and Service. In code and commands, the name is `download-server`. | download server, evidence server |
| bundle | Signed content that has the policies, the mappings and the check definitions. It is stored in an OCI registry and is addressed by digest. | content pack |
| provider | Code or a service that turns one kind of evidence source into check results. | plugin (for a provider) |
| built-in provider | A provider that is in the Konstapel code and is registered by a descriptor. Kyverno is the only one. | installed provider |
| external provider | A provider that is a separately installed service. It talks to the controller with the protocol `konstapel.provider.v1`. | installed provider, remote provider |
| registration | An `AssessmentProvider` resource. It names the endpoints of an external provider. | provider entry |
| source worker | The part of an external provider that has access to the evidence source. It collects evidence. It never evaluates. | collector service |
| evaluator | The part of an external provider that evaluates a capture. It has no access to the evidence source. | checker |
| host | The controller, when it talks to a provider. | server (for the controller) |
| scope | The namespaces, workloads and checks that the host expects. The host freezes the scope before it reads evidence. | target set |
| inventory | The list of expected subjects that the host freezes from the scope. | expected list |
| target | A namespace that the selector of a `ComplianceBinding` matches. The status of the binding counts the targets. | subject (for a namespace of a binding) |
| subject | A workload, an image or a namespace that a check applies to. | target (for a workload) |
| check | One logical test that an assessment evaluates. For Kyverno, a check is one validation inside a delivered policy. | control check, test (for a check) |
| policy | A policy that the controller delivers to the policy engine, for example a Kyverno `ValidatingPolicy`. | rule (for a policy) |
| evidence | Data about the state of the workloads. A provider collects it. | proof |
| capture | The frozen evidence of one run. A package keeps it as `capture.json`. | snapshot (for a capture alone) |
| evaluation | The result that an evaluator makes from a capture. A package keeps it as `evaluation.json`. | verdict |
| snapshot | A closed capture and the evaluation that was made from it. | capture (for the pair) |
| run | One execution of an assessment. An `AssessmentRun` records it. | job |
| assessment package | The stored output of one run. It has a kind: `Assessment` or `Diagnostic`. After the first use, write package. | evidence package, result package |
| archive | The file `package.tar.gz` of a package. | package (for the file) |
| namespace package | A package that holds only the evidence of one namespace. | team package |
| namespace projection | The check that a package holds only one namespace. | filtering |
| destination | An `EvidenceDestination`. | target (for storage), bucket (for the resource) |
| Audit, Deny | The two modes of a `ComplianceBinding`. Audit reports. Deny blocks. | monitor mode, enforce mode |
| implemented, partial, planned | The three status words. Implemented means that the code exists and tests cover it. Partial means that a part exists. Planned means that nothing exists yet. | done, ready, coming soon |

## Technical names of other projects

Write these names as shown.

| Name | Meaning |
| --- | --- |
| Kubernetes | The container platform. Resource names are `ConfigMap`, `Secret`, `ServiceAccount`, `ClusterRole`, `ClusterRoleBinding`, `RoleBinding`, `NetworkPolicy`, `Deployment`, `Pod`, `Service` and `Namespace`. |
| Kyverno | The policy engine. Its resources are `ValidatingPolicy` and `PolicyReport`. |
| cert-manager | The certificate manager. Its resources are `Issuer` and `Certificate`. |
| Prometheus | The metrics system. Its resources are `ServiceMonitor` and `PrometheusRule`. |
| CRD | A custom resource definition. It defines a resource kind in Kubernetes. |
| GitOps | A method that keeps the configuration of a cluster in Git and applies it automatically. |
| Helm | The package manager for Kubernetes. A Helm chart is not a Konstapel package. |
| OCI | The Open Container Initiative. An OCI registry stores bundles and charts. |
| OSCAL | The Open Security Controls Assessment Language. |
| NIST SP 800-53 | The catalog of security controls. Konstapel targets Revision 5. |
| C2P, compliance-to-policy-go | The OSCAL Compass library that converts between OSCAL content, policies and results. Konstapel uses version 2. |
| go-plugin | The library that runs a plugin as a separate process. |
| S3 | The object storage API. |
| Sigstore, cosign | The tools to sign artifacts and to check their signatures. |
| Trivy | A vulnerability scanner. It is planned. It is not implemented. |
| Devbox, Task | The tools for the development environment and for the commands. |
| melange, apko | The tools that build the package and the image. |
| LikeC4, Docusaurus | The tools for the architecture views and for the documentation site. |
| OpenSpec | The method for requirements, design and tasks. |
| GitHub | The service that hosts the repository and the documentation site. |

## Words to avoid

These are plain-word preferences of this project. They are not entries of the ASD-STE100 dictionary. Check each word in the official dictionary.

| Avoid | Use |
| --- | --- |
| `utilize`, `leverage` | use |
| `in order to` | to |
| `prior to` | before |
| `ensure` | make sure |
| `perform an analysis of` | analyze |
| `carry out` | do, make |
| `set up` (verb) | install, configure |
| `spin up` | start |
| `take off` | remove |
| `e.g.` | for example |
| `i.e.` | that is |
