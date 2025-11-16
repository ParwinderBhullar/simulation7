/********************************************************************************************
   SIMULATION 7 IMPLEMENTATION SCRIPT
   NAME - PARWINDER SINGH
   HUMBER ID  - N01730928
********************************************************************************************/

USE AdventureWorks2022;
GO

/*==============================================================
  TASK 1 – EXTEND Reporting.ExecutionLog FOR AUDIT METADATA
==============================================================*/
IF COL_LENGTH('Reporting.ExecutionLog', 'ExecutedBy') IS NULL  --USING CONDITION TO MAKE SCRIPT IDEMPOTENT
BEGIN
    ALTER TABLE Reporting.ExecutionLog
        ADD ExecutedBy SYSNAME NULL;
END;
GO

IF COL_LENGTH('Reporting.ExecutionLog', 'HostName') IS NULL
BEGIN
    ALTER TABLE Reporting.ExecutionLog
        ADD HostName SYSNAME NULL;
END;
GO

IF COL_LENGTH('Reporting.ExecutionLog', 'DurationMS') IS NULL
BEGIN
    ALTER TABLE Reporting.ExecutionLog
        ADD DurationMS INT NULL;
END;
GO

IF COL_LENGTH('Reporting.ExecutionLog', 'ParameterValues') IS NULL
BEGIN
    ALTER TABLE Reporting.ExecutionLog
        ADD ParameterValues NVARCHAR(MAX) NULL;
END;
GO


/*==============================================================
  TASK 4 – CENTRALIZED INPUT VALIDATION HELPER
==============================================================*/
IF OBJECT_ID('Reporting.fn_IsSuspiciousInput', 'FN') IS NOT NULL
    DROP FUNCTION Reporting.fn_IsSuspiciousInput;
GO

CREATE FUNCTION Reporting.fn_IsSuspiciousInput
(
    @Input NVARCHAR(MAX)
)
RETURNS BIT
AS
BEGIN
    DECLARE @Result BIT = 0;

    IF @Input IS NULL
        RETURN 0;

    -- VERY SIMPLE heuristic patterns (case-insensitive under default collation)
    IF @Input LIKE '%;--%' OR
       @Input LIKE '%--%' OR
       @Input LIKE '%DROP %' OR
       @Input LIKE '%INSERT %' OR
       @Input LIKE '%DELETE %' OR
       @Input LIKE '%EXEC %'
    BEGIN
        SET @Result = 1;
    END;

    RETURN @Result;
END;
GO


/*==============================================================
  TASK 2 – SECURE DSL IMPLEMENTATION
  Procedure: Reporting.DynamicSalesSummarySecure
==============================================================*/
IF OBJECT_ID('Reporting.DynamicSalesSummarySecure', 'P') IS NOT NULL
    DROP PROCEDURE Reporting.DynamicSalesSummarySecure;
GO

CREATE PROCEDURE Reporting.DynamicSalesSummarySecure
    @Territory   NVARCHAR(50)  = NULL,
    @SalesPerson NVARCHAR(100) = NULL,
    @Category    NVARCHAR(100) = NULL,
    @StartDate   DATE          = NULL,
    @EndDate     DATE          = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE 
        @StartTime     DATETIME2 = SYSDATETIME(),
        @SQL           NVARCHAR(MAX),
        @ParamDef      NVARCHAR(MAX),
        @DurationMS    INT,
        @ParamValues   NVARCHAR(MAX),
        @User          SYSNAME = ORIGINAL_LOGIN(),
        @Host          SYSNAME = HOST_NAME();

    -- Build parameter summary string for logging
    SET @ParamValues = CONCAT(
        '@Territory = ',     ISNULL(@Territory, 'NULL'), '; ',
        '@SalesPerson = ',   ISNULL(@SalesPerson, 'NULL'), '; ',
        '@Category = ',      ISNULL(@Category, 'NULL'), '; ',
        '@StartDate = ',     ISNULL(CONVERT(NVARCHAR(30), @StartDate, 126), 'NULL'), '; ',
        '@EndDate = ',       ISNULL(CONVERT(NVARCHAR(30), @EndDate, 126), 'NULL')
    );

    /* ---------- Centralized input validation (using function from Task 4) ---------- */
    IF Reporting.fn_IsSuspiciousInput(@Territory) = 1
       OR Reporting.fn_IsSuspiciousInput(@SalesPerson) = 1
       OR Reporting.fn_IsSuspiciousInput(@Category) = 1
    BEGIN
        SET @DurationMS = DATEDIFF(MILLISECOND, @StartTime, SYSDATETIME());

        INSERT INTO Reporting.ExecutionLog
            (ProcedureName, ExecutedSQL, ExecutionDate,
             ErrorMessage, ExecutedBy, HostName, DurationMS, ParameterValues)
        VALUES
            ('Reporting.DynamicSalesSummarySecure', NULL, GETDATE(),
             'RejectedInput', @User, @Host, @DurationMS, @ParamValues);

        RAISERROR('Input contains potentially dangerous patterns. Request rejected.', 16, 1);
        RETURN;
    END
    /* ------------------------------------------------------------ */

    -- Base dynamic query: territory, salesperson, category, date range
    SET @SQL = N'
        SELECT 
            t.Name AS Territory,
            p.FirstName + '' '' + p.LastName AS SalesPerson,
            pc.Name AS Category,
            SUM(s.SubTotal) AS TotalSales,
            COUNT(DISTINCT s.SalesOrderID) AS OrdersCount
        FROM Sales.SalesOrderHeader s
        INNER JOIN Sales.SalesTerritory t 
            ON s.TerritoryID = t.TerritoryID
        INNER JOIN Sales.SalesPerson sp 
            ON s.SalesPersonID = sp.BusinessEntityID
        INNER JOIN Person.Person p 
            ON sp.BusinessEntityID = p.BusinessEntityID
        INNER JOIN Sales.SalesOrderDetail sod
            ON s.SalesOrderID = sod.SalesOrderID
        INNER JOIN Production.Product pr
            ON sod.ProductID = pr.ProductID
        INNER JOIN Production.ProductSubcategory psc
            ON pr.ProductSubcategoryID = psc.ProductSubcategoryID
        INNER JOIN Production.ProductCategory pc
            ON psc.ProductCategoryID = pc.ProductCategoryID
        WHERE 1 = 1';

    -- Add filters dynamically, but still parameterized
    IF @Territory IS NOT NULL
        SET @SQL += N' AND t.Name = @Territory';

    IF @SalesPerson IS NOT NULL
        SET @SQL += N' AND (p.FirstName + '' '' + p.LastName) = @SalesPerson';

    IF @Category IS NOT NULL
        SET @SQL += N' AND pc.Name = @Category';

    IF @StartDate IS NOT NULL
        SET @SQL += N' AND s.OrderDate >= @StartDate';

    IF @EndDate IS NOT NULL
        SET @SQL += N' AND s.OrderDate <= @EndDate';

    SET @SQL += N'
        GROUP BY t.Name, p.FirstName, p.LastName, pc.Name
        ORDER BY TotalSales DESC;';

    SET @ParamDef = N'
        @Territory   NVARCHAR(50),
        @SalesPerson NVARCHAR(100),
        @Category    NVARCHAR(100),
        @StartDate   DATE,
        @EndDate     DATE';

    BEGIN TRY
        EXEC sp_executesql
            @SQL,
            @ParamDef,
            @Territory = @Territory,
            @SalesPerson = @SalesPerson,
            @Category = @Category,
            @StartDate = @StartDate,
            @EndDate = @EndDate;

        SET @DurationMS = DATEDIFF(MILLISECOND, @StartTime, SYSDATETIME());

        INSERT INTO Reporting.ExecutionLog
            (ProcedureName, ExecutedSQL, ExecutionDate,
             ErrorMessage, ExecutedBy, HostName, DurationMS, ParameterValues)
        VALUES
            ('Reporting.DynamicSalesSummarySecure', @SQL, GETDATE(),
             NULL, @User, @Host, @DurationMS, @ParamValues);
    END TRY
    BEGIN CATCH
        SET @DurationMS = DATEDIFF(MILLISECOND, @StartTime, SYSDATETIME());

        INSERT INTO Reporting.ExecutionLog
            (ProcedureName, ExecutedSQL, ExecutionDate,
             ErrorMessage, ExecutedBy, HostName, DurationMS, ParameterValues)
        VALUES
            ('Reporting.DynamicSalesSummarySecure', @SQL, GETDATE(),
             ERROR_MESSAGE(), @User, @Host, @DurationMS, @ParamValues);

        THROW;
    END CATCH
END;
GO


/*==============================================================
  TASK 3 – VULNERABLE DSL SIMULATION
  Procedure: Reporting.DynamicSalesSummaryVulnerable
==============================================================*/
IF OBJECT_ID('Reporting.DynamicSalesSummaryVulnerable', 'P') IS NOT NULL
    DROP PROCEDURE Reporting.DynamicSalesSummaryVulnerable;
GO

CREATE PROCEDURE Reporting.DynamicSalesSummaryVulnerable
    @Territory   NVARCHAR(200) = NULL,
    @SalesPerson NVARCHAR(200) = NULL,
    @Category    NVARCHAR(200) = NULL,
    @StartDate   NVARCHAR(200) = NULL,
    @EndDate     NVARCHAR(200) = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE 
        @SQL NVARCHAR(MAX),
        @StartTime DATETIME2 = SYSDATETIME(),
        @DurationMS INT,
        @User SYSNAME = ORIGINAL_LOGIN(),
        @Host SYSNAME = HOST_NAME();

    -- Base query
    SET @SQL = '
        SELECT 
            t.Name AS Territory,
            p.FirstName + '' '' + p.LastName AS SalesPerson,
            pc.Name AS Category,
            SUM(s.SubTotal) AS TotalSales,
            COUNT(DISTINCT s.SalesOrderID) AS OrdersCount
        FROM Sales.SalesOrderHeader s
        INNER JOIN Sales.SalesTerritory t 
            ON s.TerritoryID = t.TerritoryID
        INNER JOIN Sales.SalesPerson sp 
            ON s.SalesPersonID = sp.BusinessEntityID
        INNER JOIN Person.Person p 
            ON sp.BusinessEntityID = p.BusinessEntityID
        INNER JOIN Sales.SalesOrderDetail sod 
            ON s.SalesOrderID = sod.SalesOrderID
        INNER JOIN Production.Product pr 
            ON sod.ProductID = pr.ProductID
        INNER JOIN Production.ProductSubcategory psc 
            ON pr.ProductSubcategoryID = psc.ProductSubcategoryID
        INNER JOIN Production.ProductCategory pc 
            ON psc.ProductCategoryID = pc.ProductCategoryID
        WHERE 1 = 1 ';

    -------- VULNERABLE CONCATENATION --------

    IF @Territory IS NOT NULL
        SET @SQL += ' AND t.Name = ''' + @Territory; -- vulnerable

    IF @SalesPerson IS NOT NULL
        SET @SQL += ' AND (p.FirstName + '' '' + p.LastName) = ''' + @SalesPerson; -- vulnerable

    IF @Category IS NOT NULL
        SET @SQL += ' AND pc.Name = ''' + @Category;

    IF @StartDate IS NOT NULL
        SET @SQL += ' AND s.OrderDate >= ''' + @StartDate;

    IF @EndDate IS NOT NULL
        SET @SQL += ' AND s.OrderDate <= ''' + @EndDate;

    -------------------------------------------------------------

    SET @SQL += '
        GROUP BY t.Name, p.FirstName, p.LastName, pc.Name
        ORDER BY TotalSales DESC;';

    PRINT '--- EXECUTING INSECURE SQL ---';
    PRINT @SQL;

    EXEC(@SQL);   --SQL Injection
END;
GO



/*==============================================================
  TASK 5 – DSL AUDIT & PERFORMANCE REPORTING
  Procedure: Reporting.DSLAuditSummary
==============================================================*/
IF OBJECT_ID('Reporting.DSLAuditSummary', 'P') IS NOT NULL
    DROP PROCEDURE Reporting.DSLAuditSummary;
GO

CREATE PROCEDURE Reporting.DSLAuditSummary
AS
BEGIN
    SET NOCOUNT ON;

    ;WITH Base AS
    (
        SELECT
            ProcedureName,
            DurationMS,
            ErrorMessage
        FROM Reporting.ExecutionLog
        WHERE ProcedureName IN (
            'Reporting.DynamicSalesSummarySecure',
            'Reporting.DynamicSalesSummaryVulnerable'
        )
    )
    SELECT
        ProcedureName,
        COUNT(*) AS TotalExecutions,
        SUM(CASE WHEN ErrorMessage IS NULL THEN 1 ELSE 0 END) AS SuccessfulExecutions,
        SUM(CASE WHEN ErrorMessage IS NOT NULL AND ErrorMessage <> 'RejectedInput'
                 THEN 1 ELSE 0 END) AS FailedExecutions,
        SUM(CASE WHEN ErrorMessage = 'RejectedInput' THEN 1 ELSE 0 END) AS RejectedInputs,
        AVG(NULLIF(DurationMS, 0)) AS AvgDurationMS
    FROM Base
    GROUP BY ProcedureName
    ORDER BY ProcedureName;
END;
GO


/*==============================================================
  TASK 6 – TESTING
==============================================================*/

-- 1) Normal executions
EXEC Reporting.DynamicSalesSummarySecure 
    @Territory   = 'Northwest',
    @SalesPerson = NULL,
    @Category    = 'Bikes',
    @StartDate   = '2012-01-01',
    @EndDate     = '2013-12-31';

EXEC Reporting.DynamicSalesSummarySecure 
    @Territory   = NULL,
    @SalesPerson = 'David Campbell',
    @Category    = NULL,
    @StartDate   = '2012-01-01',
    @EndDate     = '2013-12-31';


-- 2) Injection attempt against the VULNERABLE procedure
EXEC Reporting.DynamicSalesSummaryVulnerable
    @Territory = 'Northwest'' UNION SELECT ''HACKED'', ''InjectedUser'', ''Injected'', 12345, 1 --',
    @SalesPerson = NULL,
    @Category = NULL,
    @StartDate = NULL,
    @EndDate = NULL;


-- 3) Same injection attempt against the SECURE procedure
EXEC Reporting.DynamicSalesSummarySecure
    @Territory   = 'Northwest''; SELECT 12345 AS InjectedValue;--',
    @SalesPerson = NULL,
    @Category    = NULL,
    @StartDate   = NULL,
    @EndDate     = NULL;


-- 4) View raw ExecutionLog
SELECT TOP 100 *
FROM Reporting.ExecutionLog
ORDER BY ExecutionDate DESC;


-- 5) Run the DSL Audit
EXEC Reporting.DSLAuditSummary;
GO
