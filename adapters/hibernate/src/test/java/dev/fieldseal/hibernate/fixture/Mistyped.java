package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;

/**
 * A sample of the pairs the compatibility table does not allow (docs/29 §11.6, #454): each legacy
 * attribute is mapped over a column of another type than its own, so a driver could read a value
 * as another value. Every non-NULL value of each is refused.
 */
@Entity
@Table(name = "bf_mistyped")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000454100")
public class Mistyped {
    @Id
    public Long id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454101") public Integer anInt;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454102") public Long aLong;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454103") public BigInteger aBig;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454104") public BigDecimal aDec;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454105") public Double aDbl;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454106") public Boolean aBool;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454107") public LocalDate aDate;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454108") public Instant anInstant;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454109") public String aText;

    @Column(columnDefinition = "varchar(32)") public Integer intVar;
    @Column(columnDefinition = "bigint") public Integer intBig;
    @Column(columnDefinition = "numeric(10,2)") public Integer intNum;
    @Column(columnDefinition = "numeric(20,2)") public Long longNum;
    @Column(columnDefinition = "numeric(10,2)") public BigInteger bigNum;
    @Column(columnDefinition = "varchar(32)") public BigDecimal decVar;
    @Column(columnDefinition = "double precision") public BigDecimal decDbl;
    @Column(columnDefinition = "real") public Double dblReal;
    @Column(columnDefinition = "varchar(32)") public Double dblVar;
    @Column(columnDefinition = "integer") public Boolean boolInt;
    @Column(columnDefinition = "timestamp(6)") public LocalDate dateTs;
    @Column(columnDefinition = "timestamp(6)") public Instant instPlain;
    @Column(columnDefinition = "integer") public String textInt;
    @Column(columnDefinition = "char(8)") public Integer intChar;
    @Column(columnDefinition = "char(8)") public String textChar;

    public Mistyped() {}
}
