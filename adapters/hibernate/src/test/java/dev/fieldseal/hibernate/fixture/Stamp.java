package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;

/** A timestamp {@code @Version} (docs/29 §11.4 item 3), with a two-column note. */
@Entity
@Table(name = "bf_stamp")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000d8")
public class Stamp {
    @Id
    public Long id;

    @Version
    public Instant version;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000d9")
    public String note;

    public String noteLegacy;

    public String status;

    public Stamp() {}
}
