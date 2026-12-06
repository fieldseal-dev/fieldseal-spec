package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** A text key, for keys that need escaping in {@code cursor_value} (PROCEDURE §5.1). */
@Entity
@Table(name = "bf_texted")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000072")
public class Texted {
    @Id
    public String id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000073")
    public String secret;

    public String secretLegacy;

    public Texted() {}
}
