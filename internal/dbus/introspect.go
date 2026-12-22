package dbus

import (
	"encoding/xml"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
)

type dynamicIntrospectable func() string

func (f dynamicIntrospectable) Introspect() (string, *dbus.Error) {
	return f(), nil
}

func marshalNode(n introspect.Node) string {
	b, err := xml.MarshalIndent(&n, "", "  ")
	if err != nil {
		return introspect.IntrospectDataString
	}
	return introspect.IntrospectDeclarationString + string(b)
}

func staticChildrenIntrospect(children ...string) dynamicIntrospectable {
	return func() string {
		nodes := make([]introspect.Node, 0, len(children))
		for _, c := range children {
			nodes = append(nodes, introspect.Node{Name: c})
		}
		return marshalNode(introspect.Node{Children: nodes})
	}
}

func serviceIntrospectNode() introspect.Node {
	return introspect.Node{
		Name: string(ServicePath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			{
				Name: IfaceProperties,
				Methods: []introspect.Method{
					{
						Name: "Get",
						Args: []introspect.Arg{
							{Name: "interface_name", Type: "s", Direction: "in"},
							{Name: "property_name", Type: "s", Direction: "in"},
							{Name: "value", Type: "v", Direction: "out"},
						},
					},
					{
						Name: "GetAll",
						Args: []introspect.Arg{
							{Name: "interface_name", Type: "s", Direction: "in"},
							{Name: "properties", Type: "a{sv}", Direction: "out"},
						},
					},
					{
						Name: "Set",
						Args: []introspect.Arg{
							{Name: "interface_name", Type: "s", Direction: "in"},
							{Name: "property_name", Type: "s", Direction: "in"},
							{Name: "value", Type: "v", Direction: "in"},
						},
					},
				},
				Signals: []introspect.Signal{
					{
						Name: "PropertiesChanged",
						Args: []introspect.Arg{
							{Name: "interface_name", Type: "s"},
							{Name: "changed_properties", Type: "a{sv}"},
							{Name: "invalidated_properties", Type: "as"},
						},
					},
				},
			},
			{
				Name: IfaceService,
				Methods: []introspect.Method{
					{
						Name: "OpenSession",
						Args: []introspect.Arg{
							{Name: "algorithm", Type: "s", Direction: "in"},
							{Name: "input", Type: "v", Direction: "in"},
							{Name: "output", Type: "v", Direction: "out"},
							{Name: "result", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "CreateCollection",
						Args: []introspect.Arg{
							{Name: "properties", Type: "a{sv}", Direction: "in"},
							{Name: "alias", Type: "s", Direction: "in"},
							{Name: "collection", Type: "o", Direction: "out"},
							{Name: "prompt", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "SearchItems",
						Args: []introspect.Arg{
							{Name: "attributes", Type: "a{ss}", Direction: "in"},
							{Name: "unlocked", Type: "ao", Direction: "out"},
							{Name: "locked", Type: "ao", Direction: "out"},
						},
					},
					{
						Name: "Unlock",
						Args: []introspect.Arg{
							{Name: "objects", Type: "ao", Direction: "in"},
							{Name: "unlocked", Type: "ao", Direction: "out"},
							{Name: "prompt", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "Lock",
						Args: []introspect.Arg{
							{Name: "objects", Type: "ao", Direction: "in"},
							{Name: "locked", Type: "ao", Direction: "out"},
							{Name: "prompt", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "GetSecrets",
						Args: []introspect.Arg{
							{Name: "items", Type: "ao", Direction: "in"},
							{Name: "session", Type: "o", Direction: "in"},
							{Name: "secrets", Type: "a{o(oayays)}", Direction: "out"},
						},
					},
					{
						Name: "ReadAlias",
						Args: []introspect.Arg{
							{Name: "name", Type: "s", Direction: "in"},
							{Name: "collection", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "SetAlias",
						Args: []introspect.Arg{
							{Name: "name", Type: "s", Direction: "in"},
							{Name: "collection", Type: "o", Direction: "in"},
						},
					},
				},
				Signals: []introspect.Signal{
					{Name: "CollectionCreated", Args: []introspect.Arg{{Name: "collection", Type: "o"}}},
					{Name: "CollectionDeleted", Args: []introspect.Arg{{Name: "collection", Type: "o"}}},
					{Name: "CollectionChanged", Args: []introspect.Arg{{Name: "collection", Type: "o"}}},
				},
				Properties: []introspect.Property{
					{Name: "Collections", Type: "ao", Access: "read"},
				},
			},
		},
		Children: []introspect.Node{
			{Name: "collection"},
			{Name: "aliases"},
			{Name: "session"},
			{Name: "prompt"},
		},
	}
}

func collectionIntrospectNode(path dbus.ObjectPath, itemChildren []string) introspect.Node {
	children := make([]introspect.Node, 0, len(itemChildren))
	for _, c := range itemChildren {
		children = append(children, introspect.Node{Name: c})
	}
	return introspect.Node{
		Name: string(path),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			propertiesIntrospectIface(),
			{
				Name: IfaceCollection,
				Methods: []introspect.Method{
					{
						Name: "Delete",
						Args: []introspect.Arg{{Name: "prompt", Type: "o", Direction: "out"}},
					},
					{
						Name: "SearchItems",
						Args: []introspect.Arg{
							{Name: "attributes", Type: "a{ss}", Direction: "in"},
							{Name: "results", Type: "ao", Direction: "out"},
						},
					},
					{
						Name: "CreateItem",
						Args: []introspect.Arg{
							{Name: "properties", Type: "a{sv}", Direction: "in"},
							{Name: "secret", Type: "(oayays)", Direction: "in"},
							{Name: "replace", Type: "b", Direction: "in"},
							{Name: "item", Type: "o", Direction: "out"},
							{Name: "prompt", Type: "o", Direction: "out"},
						},
					},
				},
				Signals: []introspect.Signal{
					{Name: "ItemCreated", Args: []introspect.Arg{{Name: "item", Type: "o"}}},
					{Name: "ItemDeleted", Args: []introspect.Arg{{Name: "item", Type: "o"}}},
					{Name: "ItemChanged", Args: []introspect.Arg{{Name: "item", Type: "o"}}},
				},
				Properties: []introspect.Property{
					{Name: "Items", Type: "ao", Access: "read"},
					{Name: "Label", Type: "s", Access: "readwrite"},
					{Name: "Locked", Type: "b", Access: "read"},
					{Name: "Created", Type: "t", Access: "read"},
					{Name: "Modified", Type: "t", Access: "read"},
				},
			},
		},
		Children: children,
	}
}

func itemIntrospectNode(path dbus.ObjectPath) introspect.Node {
	return introspect.Node{
		Name: string(path),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			propertiesIntrospectIface(),
			{
				Name: IfaceItem,
				Methods: []introspect.Method{
					{
						Name: "Delete",
						Args: []introspect.Arg{{Name: "prompt", Type: "o", Direction: "out"}},
					},
					{
						Name: "GetSecret",
						Args: []introspect.Arg{
							{Name: "session", Type: "o", Direction: "in"},
							{Name: "secret", Type: "(oayays)", Direction: "out"},
						},
					},
					{
						Name: "SetSecret",
						Args: []introspect.Arg{
							{Name: "secret", Type: "(oayays)", Direction: "in"},
						},
					},
				},
				Properties: []introspect.Property{
					{Name: "Locked", Type: "b", Access: "read"},
					{Name: "Attributes", Type: "a{ss}", Access: "readwrite"},
					{Name: "Label", Type: "s", Access: "readwrite"},
					{Name: "Created", Type: "t", Access: "read"},
					{Name: "Modified", Type: "t", Access: "read"},
				},
			},
		},
	}
}

func sessionIntrospectNode(path dbus.ObjectPath) introspect.Node {
	return introspect.Node{
		Name: string(path),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			{
				Name: IfaceSession,
				Methods: []introspect.Method{
					{Name: "Close"},
				},
			},
		},
	}
}

func promptIntrospectNode(path dbus.ObjectPath) introspect.Node {
	return introspect.Node{
		Name: string(path),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			{
				Name: IfacePrompt,
				Methods: []introspect.Method{
					{
						Name: "Prompt",
						Args: []introspect.Arg{{Name: "window_id", Type: "s", Direction: "in"}},
					},
					{Name: "Dismiss"},
				},
				Signals: []introspect.Signal{
					{
						Name: "Completed",
						Args: []introspect.Arg{
							{Name: "dismissed", Type: "b"},
							{Name: "result", Type: "v"},
						},
					},
				},
			},
		},
	}
}

func propertiesIntrospectIface() introspect.Interface {
	return introspect.Interface{
		Name: IfaceProperties,
		Methods: []introspect.Method{
			{
				Name: "Get",
				Args: []introspect.Arg{
					{Name: "interface_name", Type: "s", Direction: "in"},
					{Name: "property_name", Type: "s", Direction: "in"},
					{Name: "value", Type: "v", Direction: "out"},
				},
			},
			{
				Name: "GetAll",
				Args: []introspect.Arg{
					{Name: "interface_name", Type: "s", Direction: "in"},
					{Name: "properties", Type: "a{sv}", Direction: "out"},
				},
			},
			{
				Name: "Set",
				Args: []introspect.Arg{
					{Name: "interface_name", Type: "s", Direction: "in"},
					{Name: "property_name", Type: "s", Direction: "in"},
					{Name: "value", Type: "v", Direction: "in"},
				},
			},
		},
		Signals: []introspect.Signal{
			{
				Name: "PropertiesChanged",
				Args: []introspect.Arg{
					{Name: "interface_name", Type: "s"},
					{Name: "changed_properties", Type: "a{sv}"},
					{Name: "invalidated_properties", Type: "as"},
				},
			},
		},
	}
}
