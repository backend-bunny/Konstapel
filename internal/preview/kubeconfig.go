package preview

import (
	"errors"
	"fmt"
	"slices"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// RESTConfig loads the caller's identity from kubeconfig: the explicit path, or
// the standard KUBECONFIG / ~/.kube/config rules when path is empty, and the
// named context or the current one. Unlike controller-runtime's loader it
// never falls back to an in-cluster ServiceAccount, so a preview always runs
// with credentials the caller chose. It returns the selected context name.
func RESTConfig(path, contextName string) (*rest.Config, string, error) {
	rules := loadingRules(path)
	raw, err := rules.Load()
	if err != nil {
		return nil, "", fmt.Errorf("kubeconfig: %w", err)
	}
	if contextName == "" {
		contextName = raw.CurrentContext
	}
	if contextName == "" {
		return nil, "", errors.New("kubeconfig: no context selected and no current context")
	}
	if _, ok := raw.Contexts[contextName]; !ok {
		return nil, "", fmt.Errorf("kubeconfig: context %q not found", contextName)
	}
	cfg, err := clientcmd.NewNonInteractiveClientConfig(*raw, contextName, &clientcmd.ConfigOverrides{}, rules).ClientConfig()
	if err != nil {
		return nil, "", fmt.Errorf("kubeconfig context %q: %w", contextName, err)
	}
	return cfg, contextName, nil
}

// loadingRules are the kubeconfig rules of RESTConfig: the explicit path,
// else KUBECONFIG, else ~/.kube/config.
func loadingRules(path string) *clientcmd.ClientConfigLoadingRules {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if path != "" {
		rules.ExplicitPath = path
	}
	return rules
}

// ContextNames returns the sorted context names of the kubeconfig that
// RESTConfig loads for path. It reads only local files and returns no
// cluster, user or credential data.
func ContextNames(path string) ([]string, error) {
	raw, err := loadingRules(path).Load()
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w", err)
	}
	names := make([]string, 0, len(raw.Contexts))
	for name := range raw.Contexts {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}
