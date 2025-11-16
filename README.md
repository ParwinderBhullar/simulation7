# Simulation 7 – DSL Logic Execution and Security  

## Members
Parwinder Singh - N01730928

---

## 1. Purpose of Each Procedure

### **1.1 Reporting.DynamicSalesSummarySecure**
- Secure dynamic SQL report procedure.  
- Uses `sp_executesql` with parameters (safe).  
- Prevents SQL injection.  
- Validates input using `fn_IsSuspiciousInput`.  
- Logs user, host, runtime, and parameter values.

### **1.2 Reporting.DynamicSalesSummaryVulnerable**
- Unsafe dynamic SQL procedure for injection testing.  
- Uses string concatenation.  
- Runs SQL using `EXEC(@SQL)`.  
- Attacker can modify the SQL text.

### **1.3 Reporting.fn_IsSuspiciousInput**
- Checks input for dangerous patterns  
  (`--`, `;`, `DROP`, `INSERT`, `EXEC`).  
- Helps secure procedures block unsafe input.

### **1.4 Reporting.DSLAuditSummary**
- Summarizes system usage.  
- Shows successful runs, rejected inputs, failed executions, and average run time.

---

## 2. Testing Steps

### **2.1 Test Secure Procedure**
```sql
EXEC Reporting.DynamicSalesSummarySecure 
    @Territory = 'Northwest',
    @SalesPerson = NULL,
    @Category = 'Bikes',
    @StartDate = '2012-01-01',
    @EndDate = '2013-12-31';
2.2 Test Rejected Input
EXEC Reporting.DynamicSalesSummarySecure
    @Territory = 'DROP TABLE',
    @SalesPerson = NULL;

2.3 SQL Injection Test (Vulnerable Procedure)
EXEC Reporting.DynamicSalesSummaryVulnerable
    @Territory = 'Northwest'' UNION SELECT ''HACKED'',''InjectedUser'',''Injected'',12345,1 --';

2.4 View Audit Log
SELECT * FROM Reporting.ExecutionLog ORDER BY ExecutionDate DESC;

2.5 View Audit Summary
EXEC Reporting.DSLAuditSummary;

3. Expected Outcomes

Secure procedure runs safely with no injection.

Unsafe input is rejected in the secure version.

Vulnerable version shows how SQL injection changes the query.

ExecutionLog shows full SQL text and errors.

Audit summary compares performance of both methods.
