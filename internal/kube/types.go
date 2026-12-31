package kube

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Only the fields the agent reads are declared; the JSON decoder skips the rest.

// IntOrString decodes fields that may hold a number or a name, like a
// Service targetPort.
type IntOrString string

func (v *IntOrString) UnmarshalJSON(b []byte) error {
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		*v = IntOrString(strconv.FormatInt(n, 10))
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*v = IntOrString(s)
	return nil
}

type Node struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		Unschedulable bool `json:"unschedulable"`
		Taints        []struct {
			Key    string `json:"key"`
			Value  string `json:"value"`
			Effect string `json:"effect"`
		} `json:"taints"`
	} `json:"spec"`
	Status struct {
		Capacity    map[string]string `json:"capacity"`
		Allocatable map[string]string `json:"allocatable"`
		Conditions  []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
		NodeInfo struct {
			KubeletVersion          string `json:"kubeletVersion"`
			OSImage                 string `json:"osImage"`
			ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

type Service struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		Type         string            `json:"type"`
		ClusterIP    string            `json:"clusterIP"`
		ExternalName string            `json:"externalName"`
		ExternalIPs  []string          `json:"externalIPs"`
		Selector     map[string]string `json:"selector"`
		Ports        []struct {
			Name       string      `json:"name"`
			Port       int32       `json:"port"`
			TargetPort IntOrString `json:"targetPort"`
			NodePort   int32       `json:"nodePort"`
			Protocol   string      `json:"protocol"`
		} `json:"ports"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP       string `json:"ip"`
				Hostname string `json:"hostname"`
			} `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

// EndpointSlice says which pods, or which addresses for a Service without a
// selector, a Service sends its traffic to, and on which ports.
type EndpointSlice struct {
	Metadata  Meta `json:"metadata"`
	Endpoints []struct {
		Addresses  []string `json:"addresses"`
		Conditions struct {
			// Ready unset means ready.
			Ready *bool `json:"ready"`
		} `json:"conditions"`
		TargetRef *struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"targetRef"`
		NodeName string `json:"nodeName"`
	} `json:"endpoints"`
	Ports []struct {
		Name *string `json:"name"`
		Port *int32  `json:"port"`
	} `json:"ports"`
}

type Ingress struct {
	Metadata struct {
		Meta
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		IngressClassName *string `json:"ingressClassName"`
		// DefaultBackend takes what no rule does, or everything when there
		// are no rules.
		DefaultBackend *IngressBackend `json:"defaultBackend"`
		TLS            []struct {
			Hosts      []string `json:"hosts"`
			SecretName string   `json:"secretName"`
		} `json:"tls"`
		Rules []struct {
			Host string `json:"host"`
			HTTP *struct {
				Paths []struct {
					Path    string         `json:"path"`
					Backend IngressBackend `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

// IngressBackend is where an Ingress sends traffic: a Service's port (or a
// resource, which is left out).
type IngressBackend struct {
	Service *struct {
		Name string `json:"name"`
		Port struct {
			Number int32  `json:"number"`
			Name   string `json:"name"`
		} `json:"port"`
	} `json:"service"`
}

type PersistentVolumeClaim struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		StorageClassName *string  `json:"storageClassName"`
		VolumeName       string   `json:"volumeName"`
		AccessModes      []string `json:"accessModes"`
	} `json:"spec"`
	Status struct {
		Phase    string            `json:"phase"`
		Capacity map[string]string `json:"capacity"`
	} `json:"status"`
}

type Job struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		Completions *int32      `json:"completions"`
		Suspend     *bool       `json:"suspend"`
		Template    PodTemplate `json:"template"`
	} `json:"spec"`
	Status struct {
		Succeeded      int32      `json:"succeeded"`
		Failed         int32      `json:"failed"`
		Active         int32      `json:"active"`
		StartTime      *time.Time `json:"startTime"`
		CompletionTime *time.Time `json:"completionTime"`
		Conditions     []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

type CronJob struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		Schedule    string `json:"schedule"`
		Suspend     *bool  `json:"suspend"`
		JobTemplate struct {
			Spec struct {
				Template PodTemplate `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
	Status struct {
		Active []struct {
			Name string `json:"name"`
		} `json:"active"`
		LastScheduleTime   *time.Time `json:"lastScheduleTime"`
		LastSuccessfulTime *time.Time `json:"lastSuccessfulTime"`
	} `json:"status"`
}

type NodeMetrics struct {
	Metadata Meta              `json:"metadata"`
	Usage    map[string]string `json:"usage"`
}

type PodMetrics struct {
	Metadata   Meta `json:"metadata"`
	Containers []struct {
		Usage map[string]string `json:"usage"`
	} `json:"containers"`
}

type APIResourceList struct {
	GroupVersion string `json:"groupVersion"`
	Resources    []struct {
		Name       string   `json:"name"`
		Namespaced bool     `json:"namespaced"`
		Kind       string   `json:"kind"`
		Verbs      []string `json:"verbs"`
	} `json:"resources"`
}

type APIGroupList struct {
	Groups []struct {
		Name             string `json:"name"`
		PreferredVersion struct {
			Version string `json:"version"`
		} `json:"preferredVersion"`
		// Versions are all that the group is served in.
		Versions []struct {
			Version string `json:"version"`
		} `json:"versions"`
	} `json:"groups"`
}

type Meta struct {
	Name              string    `json:"name"`
	Namespace         string    `json:"namespace"`
	CreationTimestamp time.Time `json:"creationTimestamp"`
	// DeletionTimestamp is by when an object that is being deleted should
	// be gone: when it was asked for, and a pod's grace period.
	DeletionTimestamp *time.Time `json:"deletionTimestamp"`
	// Generation counts the changes to an object's spec.
	Generation      int64             `json:"generation"`
	Labels          map[string]string `json:"labels"`
	OwnerReferences []OwnerReference  `json:"ownerReferences"`
}

// Owner names the object that controls another as Kind/name; a
// ReplicaSet is the Deployment that owns it, which is what people manage.
func Owner(m Meta) string {
	for _, o := range m.OwnerReferences {
		if o.Controller == nil || !*o.Controller {
			continue
		}
		if o.Kind == "ReplicaSet" {
			if h := m.Labels["pod-template-hash"]; h != "" && strings.HasSuffix(o.Name, "-"+h) {
				return "Deployment/" + strings.TrimSuffix(o.Name, "-"+h)
			}
		}
		return o.Kind + "/" + o.Name
	}
	return ""
}

type OwnerReference struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller *bool  `json:"controller"`
}

type Namespace struct {
	Metadata Meta `json:"metadata"`
	Status   struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

// ResourceNeeds are what a container, or a pod as a whole, asks for and may
// take.
type ResourceNeeds struct {
	Requests map[string]string `json:"requests"`
	Limits   map[string]string `json:"limits"`
}

type Container struct {
	Name      string        `json:"name"`
	Image     string        `json:"image"`
	Resources ResourceNeeds `json:"resources"`
	// RestartPolicy "Always" on an init container makes it a sidecar.
	RestartPolicy string          `json:"restartPolicy"`
	Ports         []ContainerPort `json:"ports"`
	// Command and Args tell, for Traefik, its entry points and providers.
	Command []string `json:"command"`
	Args    []string `json:"args"`
	// Only whether each probe is there matters here.
	ReadinessProbe *struct{} `json:"readinessProbe"`
	LivenessProbe  *struct{} `json:"livenessProbe"`
	StartupProbe   *struct{} `json:"startupProbe"`
}

type ContainerPort struct {
	Name          string `json:"name"`
	ContainerPort int32  `json:"containerPort"`
	HostPort      int32  `json:"hostPort"`
	Protocol      string `json:"protocol"`
}

type PodTemplate struct {
	Spec struct {
		// HostNetwork puts the pods on their node's network: their ports
		// are the node's.
		HostNetwork    bool              `json:"hostNetwork"`
		InitContainers []Container       `json:"initContainers"`
		Containers     []Container       `json:"containers"`
		NodeSelector   map[string]string `json:"nodeSelector"`
		Affinity       *Affinity         `json:"affinity"`
	} `json:"spec"`
}

// Affinity holds the required node affinity: the node labels a pod needs.
type Affinity struct {
	NodeAffinity *struct {
		Required *struct {
			Terms []struct {
				MatchExpressions []Requirement `json:"matchExpressions"`
			} `json:"nodeSelectorTerms"`
		} `json:"requiredDuringSchedulingIgnoredDuringExecution"`
	} `json:"nodeAffinity"`
}

// Requirement is one expression of a label selector: Key, an Operator (In,
// NotIn, Exists, DoesNotExist) and Values.
type Requirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

// LabelSelector picks objects by their labels; an empty one picks all.
type LabelSelector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []Requirement     `json:"matchExpressions"`
}

// NetworkPolicy declares the incoming rules the agent reads; egress does
// not decide whether connections reach a pod.
type NetworkPolicy struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		PodSelector LabelSelector       `json:"podSelector"`
		PolicyTypes []string            `json:"policyTypes"`
		Ingress     []NetworkPolicyRule `json:"ingress"`
	} `json:"spec"`
}

type NetworkPolicyRule struct {
	From  []NetworkPolicyPeer `json:"from"`
	Ports []NetworkPolicyPort `json:"ports"`
}

type NetworkPolicyPeer struct {
	PodSelector       *LabelSelector `json:"podSelector"`
	NamespaceSelector *LabelSelector `json:"namespaceSelector"`
	IPBlock           *struct {
		CIDR   string   `json:"cidr"`
		Except []string `json:"except"`
	} `json:"ipBlock"`
}

type NetworkPolicyPort struct {
	Protocol string       `json:"protocol"`
	Port     *IntOrString `json:"port"`
	EndPort  *int32       `json:"endPort"`
}

// Replicated covers Deployments and StatefulSets, which share these fields.
type Replicated struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		Replicas *int32      `json:"replicas"`
		Template PodTemplate `json:"template"`
		// Paused is a Deployment's: it starts no new pods until resumed.
		Paused bool `json:"paused"`
		// UpdateStrategy is a StatefulSet's (a Deployment has Strategy).
		UpdateStrategy UpdateStrategy `json:"updateStrategy"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		// Replicas are the pods there are, of every version.
		Replicas        int32 `json:"replicas"`
		ReadyReplicas   int32 `json:"readyReplicas"`
		UpdatedReplicas int32 `json:"updatedReplicas"`
	} `json:"status"`
}

// UpdateStrategy says how a StatefulSet or a DaemonSet replaces its pods:
// RollingUpdate (up to a partition, for a StatefulSet) or OnDelete.
type UpdateStrategy struct {
	Type          string `json:"type"`
	RollingUpdate *struct {
		Partition *int32 `json:"partition"`
	} `json:"rollingUpdate"`
}

// Manual reports whether new pods wait for someone to delete the old ones.
func (u UpdateStrategy) Manual() bool {
	return u.Type == "OnDelete" || (u.RollingUpdate != nil && u.RollingUpdate.Partition != nil && *u.RollingUpdate.Partition > 0)
}

type DaemonSet struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		Template       PodTemplate    `json:"template"`
		UpdateStrategy UpdateStrategy `json:"updateStrategy"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration     int64 `json:"observedGeneration"`
		DesiredNumberScheduled int32 `json:"desiredNumberScheduled"`
		NumberReady            int32 `json:"numberReady"`
		UpdatedNumberScheduled int32 `json:"updatedNumberScheduled"`
	} `json:"status"`
}

type ContainerState struct {
	Running *struct{} `json:"running"`
	Waiting *struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	} `json:"waiting"`
	Terminated *struct {
		Reason     string     `json:"reason"`
		ExitCode   int32      `json:"exitCode"`
		Message    string     `json:"message"`
		FinishedAt *time.Time `json:"finishedAt"`
	} `json:"terminated"`
}

type ContainerStatus struct {
	Name string `json:"name"`
	// Image is the image the container runs, and ImageID the digest it was
	// pulled by (docker-pullable://host/repo@sha256:... and the like).
	Image        string         `json:"image"`
	ImageID      string         `json:"imageID"`
	Ready        bool           `json:"ready"`
	Started      bool           `json:"started"`
	RestartCount int32          `json:"restartCount"`
	State        ContainerState `json:"state"`
	LastState    ContainerState `json:"lastState"`
}

// Volume is a pod's volume, as far as a claim is behind it: one that is
// named, or one that is made for the pod alone.
type Volume struct {
	Name                  string `json:"name"`
	PersistentVolumeClaim *struct {
		ClaimName string `json:"claimName"`
	} `json:"persistentVolumeClaim"`
	Ephemeral *struct{} `json:"ephemeral"`
}

type Pod struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		NodeName         string      `json:"nodeName"`
		HostNetwork      bool        `json:"hostNetwork"`
		RestartPolicy    string      `json:"restartPolicy"`
		Containers       []Container `json:"containers"`
		InitContainers   []Container `json:"initContainers"`
		ImagePullSecrets []struct {
			Name string `json:"name"`
		} `json:"imagePullSecrets"`
		Volumes []Volume `json:"volumes"`
		// Resources are the pod's as a whole, which go before the sum of its
		// containers'; Overhead what its runtime takes besides.
		Resources ResourceNeeds     `json:"resources"`
		Overhead  map[string]string `json:"overhead"`
	} `json:"spec"`
	Status struct {
		Phase                 string            `json:"phase"`
		Message               string            `json:"message"`
		Reason                string            `json:"reason"`
		PodIP                 string            `json:"podIP"`
		StartTime             *time.Time        `json:"startTime"`
		ContainerStatuses     []ContainerStatus `json:"containerStatuses"`
		InitContainerStatuses []ContainerStatus `json:"initContainerStatuses"`
		Conditions            []PodCondition    `json:"conditions"`
	} `json:"status"`
}

type PodCondition struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

type Event struct {
	Metadata       Meta `json:"metadata"`
	InvolvedObject struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"involvedObject"`
	Reason         string    `json:"reason"`
	Message        string    `json:"message"`
	Type           string    `json:"type"`
	Count          int32     `json:"count"`
	FirstTimestamp time.Time `json:"firstTimestamp"`
	LastTimestamp  time.Time `json:"lastTimestamp"`
	EventTime      time.Time `json:"eventTime"`
	// Series is how often, and when last, an event of the newer API was
	// seen again, as the scheduler's: its count and lastTimestamp stay empty.
	Series *struct {
		Count            int32     `json:"count"`
		LastObservedTime time.Time `json:"lastObservedTime"`
	} `json:"series"`
	Source struct {
		Component string `json:"component"`
		Host      string `json:"host"`
	} `json:"source"`
	ReportingController string `json:"reportingComponent"`
}

// ReplicaSet carries what a Deployment's rollout history needs.
type ReplicaSet struct {
	Metadata struct {
		Meta
		UID         string            `json:"uid"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int32      `json:"replicas"`
		Template PodTemplate `json:"template"`
	} `json:"spec"`
	Status struct {
		ReadyReplicas int32 `json:"readyReplicas"`
	} `json:"status"`
}

// IngressRoute is Traefik's own kind of route (traefik.io, or
// traefik.containo.us before Traefik 3); IngressRouteTCP and
// IngressRouteUDP have the same shape, a UDP route without a match.
type IngressRoute struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		EntryPoints []string `json:"entryPoints"`
		Routes      []struct {
			Match    string `json:"match"`
			Services []struct {
				Name      string      `json:"name"`
				Namespace string      `json:"namespace"`
				Port      IntOrString `json:"port"`
				Kind      string      `json:"kind"`
			} `json:"services"`
			Middlewares []struct {
				Name string `json:"name"`
			} `json:"middlewares"`
		} `json:"routes"`
		TLS *struct {
			SecretName   string `json:"secretName"`
			CertResolver string `json:"certResolver"`
			Passthrough  bool   `json:"passthrough"`
		} `json:"tls"`
	} `json:"spec"`
}
