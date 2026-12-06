package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** A table that names its schema, read and written as {@code bfschema.bf_schemed}. */
@Entity
@Table(schema = "bfschema", name = "bf_schemed")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000076")
public class Schemed {
    @Id
    public Long id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000077")
    public String secret;

    public String secretLegacy;

    public Schemed() {}
}
