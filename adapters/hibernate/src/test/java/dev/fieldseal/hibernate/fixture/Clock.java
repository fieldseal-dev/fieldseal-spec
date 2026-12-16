package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.time.OffsetDateTime;

/**
 * Legacy date-times in plain {@code timestamp} columns, read as {@code TIMESTAMP} through
 * {@code hibernate.jdbc.time_zone} (docs/29 §11.3, §11.6; the review of #460).
 */
@Entity
@Table(name = "bf_clock")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000454200")
public class Clock {
    @Id
    public Long id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454201")
    public Instant at;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454202")
    public OffsetDateTime stamp;

    @Column(columnDefinition = "timestamp(6)")
    public Instant atLegacy;

    @Column(columnDefinition = "timestamp(6)")
    public OffsetDateTime stampLegacy;

    public Clock() {}
}
