// Writes, for every <name>.json in the directory given as argument, what
// Kubernetes makes of it: <name>.pb, the protobuf body, and <name>.go.json,
// the JSON of the object decoded from that body. A <name>.watch.json holds an array of
// {type, object} and gives <name>.watch.pb, the framed watch stream.
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	jsonserializer "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	clientscheme "k8s.io/client-go/kubernetes/scheme"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	dir := os.Args[1]
	scheme := runtime.NewScheme()
	must(clientscheme.AddToScheme(scheme))
	must(apiextensionsv1.AddToScheme(scheme))
	must(metav1.AddMetaToScheme(scheme))
	asJSON := jsonserializer.NewSerializerWithOptions(jsonserializer.DefaultMetaFactory, scheme, scheme, jsonserializer.SerializerOptions{})
	asProto := protobuf.NewSerializer(scheme, scheme)
	stream := protobuf.NewRawSerializer(scheme, scheme)

	body := func(data []byte) []byte {
		object, _, err := asJSON.Decode(data, nil, nil)
		must(err)
		var encoded bytes.Buffer
		must(asProto.Encode(object, &encoded))
		return encoded.Bytes()
	}

	inputs, err := filepath.Glob(filepath.Join(dir, "*.json"))
	must(err)
	for _, input := range inputs {
		if strings.HasSuffix(input, ".go.json") {
			continue
		}
		data, err := os.ReadFile(input)
		must(err)
		base := strings.TrimSuffix(input, ".json")
		if strings.HasSuffix(base, ".watch") {
			var events []struct {
				Type   string
				Object json.RawMessage
			}
			must(json.Unmarshal(data, &events))
			var frames bytes.Buffer
			writer := protobuf.LengthDelimitedFramer.NewFrameWriter(&frames)
			for _, event := range events {
				encoded := body(event.Object)
				must(stream.Encode(&metav1.WatchEvent{Type: event.Type, Object: runtime.RawExtension{Raw: encoded}}, writer))
			}
			must(os.WriteFile(base+".pb", frames.Bytes(), 0o644))
			continue
		}
		encoded := body(data)
		must(os.WriteFile(base+".pb", encoded, 0o644))
		decoded, _, err := asProto.Decode(encoded, nil, nil)
		must(err)
		var again bytes.Buffer
		must(asJSON.Encode(decoded, &again))
		must(os.WriteFile(base+".go.json", again.Bytes(), 0o644))
	}
}
