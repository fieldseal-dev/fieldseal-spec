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
import java.time.OffsetDateTime;

/**
 * The legacy column's type against its attribute's (docs/29 §11.6, #454): one encrypted attribute
 * per supported Java type, a legacy attribute for each pair the compatibility table allows, each
 * over a column of the type it names, and a {@code String} legacy attribute over text for each
 * target the supported path converts.
 */
@Entity
@Table(name = "bf_paired")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000454000")
public class Paired {
    @Id
    public Long id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454001") public Integer anInt;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454002") public Long aLong;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454003") public Short aShort;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454004") public BigInteger aBig;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454005") public BigDecimal aDec;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454006") public Double aDbl;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454007") public Boolean aBool;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454008") public LocalDate aDate;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000454009") public Instant anInstant;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-00000045400a") public OffsetDateTime anOffset;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-00000045400b") public String aText;
    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-00000045400c") public byte[] aBlob;

    // Each pair the table allows: the attribute's type over a column of the named type.
    public Integer intInt;
    @Column(columnDefinition = "smallint") public Integer intSmall;
    public Long longBig;
    @Column(columnDefinition = "integer") public Long longInt;
    @Column(columnDefinition = "smallint") public Long longSmall;
    public Short shortSmall;
    @Column(columnDefinition = "numeric(38,0)") public BigInteger bigNum;
    @Column(columnDefinition = "numeric(38,6)") public BigDecimal decNum;
    @Column(columnDefinition = "decimal(20,6)") public BigDecimal decDec;
    @Column(columnDefinition = "double precision") public Double dblDbl;
    public Boolean boolBool;
    public LocalDate dateDate;
    @Column(columnDefinition = "timestamp(6) with time zone") public Instant instTz;
    @Column(columnDefinition = "timestamp(6) with time zone") public OffsetDateTime offTz;
    @Column(columnDefinition = "varchar(64)") public String textVar;
    @Column(columnDefinition = "char(8)") public String textChar;
    @Column(columnDefinition = "text") public String textText;
    @Column(columnDefinition = "bytea") public byte[] blobBin;
    public byte[] blobDefault;

    // The supported path: a String over text, converted strictly as the target's value.
    @Column(columnDefinition = "varchar(64)") public String intText;
    @Column(columnDefinition = "varchar(64)") public String longText;
    @Column(columnDefinition = "varchar(64)") public String shortText;
    @Column(columnDefinition = "varchar(64)") public String bigText;
    @Column(columnDefinition = "varchar(64)") public String decText;
    @Column(columnDefinition = "varchar(64)") public String dateText;
    @Column(columnDefinition = "varchar(64)") public String instText;
    @Column(columnDefinition = "varchar(64)") public String offText;

    public Paired() {}
}
