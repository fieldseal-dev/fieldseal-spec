package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** An {@code Instant} with a legacy column, for the time-zone guard (docs/29 §11.3). */
@Entity
@Table(name = "bf_moment")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000f0")
public class Moment {
    @Id
    public Long id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000f1")
    public Instant at;

    public Instant atLegacy;

    public Moment() {}
}
