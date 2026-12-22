package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// readConfig — hive.yaml без суворої перевірки полів: розділи й поля, яких Hive більше не має (старі простори:
// lab, feeds, black, own, …), не ламають відкриття — вони повертаються як попередження і зникають з файлу при
// наступному збереженні. Помилки типів (рядок замість списку тощо) лишаються помилками.
func readConfig(p string, c *Config) (warnings []string, err error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(p), err)
	}
	if len(n.Content) == 0 {
		return nil, nil
	}
	if err := n.Content[0].Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(p), err)
	}
	for _, k := range unknownKeys(n.Content[0], reflect.TypeOf(*c), "") {
		warnings = append(warnings, fmt.Sprintf("hive.yaml: %s — Hive цього більше не має; ігнорується і зникне при наступному збереженні", k))
	}
	return warnings, nil
}

// unknownKeys — ключі YAML, яких немає в структурі t (за тегами yaml), рекурсивно: вкладені структури й списки.
func unknownKeys(n *yaml.Node, t reflect.Type, path string) []string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case n.Kind == yaml.MappingNode && t.Kind() == reflect.Struct:
		known := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name := strings.Split(f.Tag.Get("yaml"), ",")[0]
			if name == "-" || !f.IsExported() {
				continue
			}
			if name == "" {
				name = strings.ToLower(f.Name)
			}
			known[name] = f.Type
		}
		var out []string
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			p := k
			if path != "" {
				p = path + "." + k
			}
			ft, ok := known[k]
			if !ok {
				out = append(out, p)
				continue
			}
			out = append(out, unknownKeys(n.Content[i+1], ft, p)...)
		}
		return out
	case n.Kind == yaml.SequenceNode && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array):
		var out []string
		for i, c := range n.Content {
			out = append(out, unknownKeys(c, t.Elem(), fmt.Sprintf("%s[%d]", path, i))...)
		}
		return out
	}
	return nil
}
