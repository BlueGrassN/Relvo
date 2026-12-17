use std::path::Path;

use prost_types::{
    DescriptorProto,
    field_descriptor_proto::{Label, Type},
};

type Shape = (&'static str, &'static str, &'static [(&'static str, Type)]);

fn check_child(message: &DescriptorProto, name: &str, fields: &[(&str, Type)]) {
    assert_eq!(message.name.as_deref(), Some(name));
    assert_eq!(message.oneof_decl.len(), 0);
    assert_eq!(message.nested_type.len(), 0);
    assert_eq!(message.enum_type.len(), 0);
    assert_eq!(message.extension.len(), 0);
    assert_eq!(message.extension_range.len(), 0);
    assert_eq!(message.field.len(), fields.len());
    for (i, (actual, &(field_name, field_type))) in message.field.iter().zip(fields).enumerate() {
        assert_eq!(actual.name.as_deref(), Some(field_name));
        assert_eq!(actual.number, Some(i32::try_from(i + 1).unwrap()));
        assert_eq!(actual.r#type, Some(field_type as i32));
        assert_eq!(actual.label, Some(Label::Required as i32));
        assert_eq!(actual.oneof_index, None);
        assert_eq!(actual.default_value, None);
    }
}

#[test]
fn compile_only_the_new_schema_and_check_its_closed_descriptor() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let name = "relvo/control/public/v1/session.proto";
    let set = protox::compile([root.join(name)], [&root]).unwrap();
    assert_eq!(set.file.len(), 1);
    let file = &set.file[0];
    assert_eq!(file.name.as_deref(), Some(name));
    assert_eq!(file.package.as_deref(), Some("relvo.control.public.v1"));
    assert_eq!(file.syntax.as_deref().unwrap_or("proto2"), "proto2");
    assert_eq!(file.dependency.len(), 0);
    assert_eq!(file.service.len(), 0);
    assert_eq!(file.enum_type.len(), 0);
    assert_eq!(file.extension.len(), 0);
    assert_eq!(file.message_type.len(), 5);

    let envelope = &file.message_type[0];
    assert_eq!(envelope.name.as_deref(), Some("IdentityRecord"));
    assert_eq!(envelope.nested_type.len(), 0);
    assert_eq!(envelope.enum_type.len(), 0);
    assert_eq!(envelope.extension.len(), 0);
    assert_eq!(envelope.extension_range.len(), 0);
    assert_eq!(envelope.oneof_decl.len(), 1);
    assert_eq!(envelope.oneof_decl[0].name.as_deref(), Some("record"));
    assert_eq!(envelope.field.len(), 4);

    let shapes: [Shape; 4] = [
        (
            "agent_hello",
            "AgentHello",
            &[
                ("na", Type::Bytes),
                ("ta", Type::Uint64),
                ("node", Type::Bytes),
            ],
        ),
        (
            "panel_proof",
            "PanelProof",
            &[
                ("np", Type::Bytes),
                ("tp", Type::Uint64),
                ("p", Type::Bytes),
            ],
        ),
        ("node_proof", "NodeProof", &[("a", Type::Bytes)]),
        ("identity_result", "IdentityResult", &[("r", Type::Bytes)]),
    ];
    for (i, (name, child, fields)) in shapes.into_iter().enumerate() {
        let arm = &envelope.field[i];
        let expected_type = format!(".relvo.control.public.v1.{child}");
        assert_eq!(arm.name.as_deref(), Some(name));
        assert_eq!(arm.number, Some(i32::try_from(i + 1).unwrap()));
        assert_eq!(arm.r#type, Some(Type::Message as i32));
        assert_eq!(arm.label, Some(Label::Optional as i32));
        assert_eq!(arm.oneof_index, Some(0));
        assert_eq!(arm.type_name.as_deref(), Some(expected_type.as_str()));
        check_child(&file.message_type[i + 1], child, fields);
    }
}
