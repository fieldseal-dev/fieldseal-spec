package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import java.time.Instant;
import java.time.OffsetDateTime;

/**
 * Legacy date-times in plain {@code timestamp} columns, read as {@code TIMESTAMP} through
 * {@code hibernate.jdbc.time_zone} (docs/29 §11.3, §11.6; the reviews of #460), and one over a
 * column with an offset, which that mapping does not read.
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

    /** The per-attribute route to the same read: no global setting but the zone. */
    @JdbcTypeCode(SqlTypes.TIMESTAMP)
    @Column(columnDefinition = "timestamp(6)")
    public Instant atCoded;

    @JdbcTypeCode(SqlTypes.TIMESTAMP)
    @Column(columnDefinition = "timestamp(6)")
    public OffsetDateTime stampCoded;

    /** A plain TIMESTAMP mapping over a column that holds an offset: refused. */
    @JdbcTypeCode(SqlTypes.TIMESTAMP)
    @Column(columnDefinition = "timestamp(6) with time zone")
    public Instant atZoned;

    /** Over a column with an offset, under a global setting that maps a plain TIMESTAMP. */
    @JdbcTypeCode(SqlTypes.TIMESTAMP_UTC)
    @Column(columnDefinition = "timestamp(6) with time zone")
    public Instant atUtc;

    @JdbcTypeCode(SqlTypes.TIMESTAMP_UTC)
    @Column(columnDefinition = "timestamp(6) with time zone")
    public OffsetDateTime stampUtc;

    public Clock() {}
}
