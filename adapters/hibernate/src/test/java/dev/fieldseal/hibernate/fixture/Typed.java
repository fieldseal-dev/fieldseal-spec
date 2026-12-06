package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * A {@code String} key mapped to the database's uuid type, and one tenant column of each of
 * PROCEDURE §5.5's other types: int, uuid and binary.
 */
@Entity
@Table(name = "bf_typed")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000074")
public class Typed {
    @Id
    @JdbcTypeCode(SqlTypes.UUID)
    public String id;

    public Integer tenantInt;

    public UUID tenantUuid;

    public byte[] tenantBin;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000075", tenantBound = true)
    public String secret;

    public String secretLegacy;

    public Typed() {}
}
