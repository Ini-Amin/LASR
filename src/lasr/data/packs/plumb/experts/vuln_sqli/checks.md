# SQL Injection Auditor Verification Checklist

- [ ] Input-to-query context and quoting are mapped.
- [ ] Boolean baseline uses the same endpoint with true and false conditions.
- [ ] Arithmetic or string concatenation confirms SQL evaluation.
- [ ] Order, filter, and raw ORM fragments are tested separately.
- [ ] A controlled table confirms the data access path where used.
- [ ] Time-based claims use repeated samples against a stable baseline.
- [ ] WAF blocking is separated from injection failure.
- [ ] Request rate and database load remain within scope.
