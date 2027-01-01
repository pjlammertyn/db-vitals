-- SPDX-License-Identifier: MPL-2.0
-- Canonical Microsoft Northwind sample schema + deterministic preload for db-vitals loadsim.
-- Idempotent: safe to re-run on container restarts.
-- Preloaded counts: 8 categories, 29 suppliers, 77 products (IDs 1..3 reserved for blocking/deadlock demos),
-- 91 customers, 9 employees, 3 shippers, 15,000 orders (OrderID 10248..25247), ~30,000 order details.

USE [Northwind];
GO

IF OBJECT_ID(N'dbo.Categories', N'U') IS NULL
CREATE TABLE dbo.Categories (
    CategoryID   INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    CategoryName NVARCHAR(30) NOT NULL,
    Description  NVARCHAR(256) NULL
);
GO

IF OBJECT_ID(N'dbo.Suppliers', N'U') IS NULL
CREATE TABLE dbo.Suppliers (
    SupplierID  INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    CompanyName NVARCHAR(60) NOT NULL,
    ContactName NVARCHAR(40) NULL,
    City        NVARCHAR(30) NULL,
    Country     NVARCHAR(30) NULL
);
GO

IF OBJECT_ID(N'dbo.Products', N'U') IS NULL
CREATE TABLE dbo.Products (
    ProductID       INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    ProductName     NVARCHAR(60) NOT NULL,
    SupplierID      INT NULL REFERENCES dbo.Suppliers(SupplierID),
    CategoryID      INT NULL REFERENCES dbo.Categories(CategoryID),
    QuantityPerUnit NVARCHAR(30) NULL,
    UnitPrice       MONEY NOT NULL DEFAULT (0),
    UnitsInStock    SMALLINT NOT NULL DEFAULT (0),
    UnitsOnOrder    SMALLINT NOT NULL DEFAULT (0),
    ReorderLevel    SMALLINT NOT NULL DEFAULT (0),
    Discontinued    BIT NOT NULL DEFAULT (0)
);
GO

IF OBJECT_ID(N'dbo.Region', N'U') IS NULL
CREATE TABLE dbo.Region (
    RegionID          INT NOT NULL PRIMARY KEY,
    RegionDescription NCHAR(50) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.Territories', N'U') IS NULL
CREATE TABLE dbo.Territories (
    TerritoryID          NVARCHAR(20) NOT NULL PRIMARY KEY,
    TerritoryDescription NCHAR(50) NOT NULL,
    RegionID             INT NOT NULL REFERENCES dbo.Region(RegionID)
);
GO

IF OBJECT_ID(N'dbo.Employees', N'U') IS NULL
CREATE TABLE dbo.Employees (
    EmployeeID INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    LastName   NVARCHAR(30) NOT NULL,
    FirstName  NVARCHAR(20) NOT NULL,
    Title      NVARCHAR(50) NULL,
    City       NVARCHAR(30) NULL,
    Country    NVARCHAR(30) NULL
);
GO

IF OBJECT_ID(N'dbo.Shippers', N'U') IS NULL
CREATE TABLE dbo.Shippers (
    ShipperID   INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    CompanyName NVARCHAR(40) NOT NULL,
    Phone       NVARCHAR(24) NULL
);
GO

IF OBJECT_ID(N'dbo.Customers', N'U') IS NULL
CREATE TABLE dbo.Customers (
    CustomerID  NCHAR(5) NOT NULL PRIMARY KEY,
    CompanyName NVARCHAR(60) NOT NULL,
    ContactName NVARCHAR(40) NULL,
    City        NVARCHAR(30) NULL,
    Country     NVARCHAR(30) NULL
);
GO

IF OBJECT_ID(N'dbo.Orders', N'U') IS NULL
CREATE TABLE dbo.Orders (
    OrderID        INT IDENTITY(10248,1) NOT NULL PRIMARY KEY,
    CustomerID     NCHAR(5) NULL REFERENCES dbo.Customers(CustomerID),
    EmployeeID     INT NULL REFERENCES dbo.Employees(EmployeeID),
    OrderDate      DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    RequiredDate   DATETIME2 NULL,
    ShippedDate    DATETIME2 NULL,
    ShipVia        INT NULL REFERENCES dbo.Shippers(ShipperID),
    Freight        MONEY NOT NULL DEFAULT (0),
    ShipName       NVARCHAR(60) NULL,
    ShipCity       NVARCHAR(30) NULL,
    ShipCountry    NVARCHAR(30) NULL
);
GO

IF OBJECT_ID(N'dbo.[Order Details]', N'U') IS NULL
CREATE TABLE dbo.[Order Details] (
    OrderID   INT NOT NULL REFERENCES dbo.Orders(OrderID),
    ProductID INT NOT NULL REFERENCES dbo.Products(ProductID),
    UnitPrice MONEY NOT NULL DEFAULT (0),
    Quantity  SMALLINT NOT NULL DEFAULT (1),
    Discount  REAL NOT NULL DEFAULT (0),
    CONSTRAINT PK_Order_Details PRIMARY KEY (OrderID, ProductID)
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Orders_CustomerID' AND object_id = OBJECT_ID(N'dbo.Orders'))
    CREATE INDEX IX_Orders_CustomerID ON dbo.Orders (CustomerID);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Orders_OrderDate' AND object_id = OBJECT_ID(N'dbo.Orders'))
    CREATE INDEX IX_Orders_OrderDate ON dbo.Orders (OrderDate);
-- Intentionally unused index to exercise db-vitals Unused Index Advisor.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Orders_UnusedShipName' AND object_id = OBJECT_ID(N'dbo.Orders'))
    CREATE INDEX IX_Orders_UnusedShipName ON dbo.Orders (ShipName);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrderDetails_ProductID' AND object_id = OBJECT_ID(N'dbo.[Order Details]'))
    CREATE INDEX IX_OrderDetails_ProductID ON dbo.[Order Details] (ProductID);
GO

-- Reference seed data
IF NOT EXISTS (SELECT 1 FROM dbo.Categories)
BEGIN
    SET IDENTITY_INSERT dbo.Categories ON;
    INSERT INTO dbo.Categories (CategoryID, CategoryName, Description) VALUES
        (1, N'Beverages', N'Soft drinks, coffees, teas, beers, and ales'),
        (2, N'Condiments', N'Sweet and savory sauces, relishes, spreads, and seasonings'),
        (3, N'Confections', N'Desserts, candies, and sweet breads'),
        (4, N'Dairy Products', N'Cheeses'),
        (5, N'Grains/Cereals', N'Breads, crackers, pasta, and cereal'),
        (6, N'Meat/Poultry', N'Prepared meats'),
        (7, N'Produce', N'Dried fruit and bean curd'),
        (8, N'Seafood', N'Seaweed and fish');
    SET IDENTITY_INSERT dbo.Categories OFF;
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.Region)
BEGIN
    INSERT INTO dbo.Region (RegionID, RegionDescription) VALUES
        (1, N'Eastern'), (2, N'Western'), (3, N'Northern'), (4, N'Southern');
    INSERT INTO dbo.Territories (TerritoryID, TerritoryDescription, RegionID) VALUES
        (N'01581', N'Westboro', 1), (N'02116', N'Boston', 1),
        (N'90405', N'Santa Monica', 2), (N'98104', N'Seattle', 2),
        (N'55439', N'Minneapolis', 3), (N'30346', N'Atlanta', 4);
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.Suppliers)
BEGIN
    SET IDENTITY_INSERT dbo.Suppliers ON;
    INSERT INTO dbo.Suppliers (SupplierID, CompanyName, ContactName, City, Country) VALUES
        (1, N'Exotic Liquids', N'Charlotte Cooper', N'London', N'UK'),
        (2, N'New Orleans Cajun Delights', N'Shelley Burke', N'New Orleans', N'USA'),
        (3, N'Grandma Kelly''s Homestead', N'Regina Murphy', N'Ann Arbor', N'USA'),
        (4, N'Tokyo Traders', N'Yoshi Nagase', N'Tokyo', N'Japan'),
        (5, N'Cooperativa de Quesos ''Las Cabras''', N'Antonio del Valle', N'Oviedo', N'Spain'),
        (6, N'Mayumi''s', N'Mayumi Ohno', N'Osaka', N'Japan'),
        (7, N'Pavlova, Ltd.', N'Ian Devling', N'Melbourne', N'Australia'),
        (8, N'Specialty Biscuits, Ltd.', N'Peter Wilson', N'Manchester', N'UK'),
        (9, N'PB Knäckebröd AB', N'Lars Peterson', N'Göteborg', N'Sweden'),
        (10, N'Refrescos Americanas LTDA', N'Carlos Diaz', N'Sao Paulo', N'Brazil'),
        (11, N'Heli Süßwaren GmbH & Co. KG', N'Petra Winkler', N'Berlin', N'Germany'),
        (12, N'Plutzer Lebensmittelgroßmärkte AG', N'Martin Bein', N'Frankfurt', N'Germany'),
        (13, N'Nord-Ost-Fisch Handelsgesellschaft mbH', N'Sven Petersen', N'Cuxhaven', N'Germany'),
        (14, N'Formaggi Fortini s.r.l.', N'Elio Rossi', N'Ravenna', N'Italy'),
        (15, N'Norske Meierier', N'Beate Vileid', N'Sandvika', N'Norway'),
        (16, N'Bigfoot Breweries', N'Cheryl Saylor', N'Bend', N'USA'),
        (17, N'Svensk Sjöföda AB', N'Michael Björn', N'Stockholm', N'Sweden'),
        (18, N'Aux joyeux ecclésiastiques', N'Guylène Nodier', N'Paris', N'France'),
        (19, N'New England Seafood Cannery', N'Robb Merchant', N'Boston', N'USA'),
        (20, N'Leka Trading', N'Chandra Leka', N'Singapore', N'Singapore'),
        (21, N'Lyngbysild', N'Niels Petersen', N'Lyngby', N'Denmark'),
        (22, N'Zaanse Snoepfabriek', N'Dirk Luchte', N'Zaandam', N'Netherlands'),
        (23, N'Karkki Oy', N'Anne Heikkonen', N'Lappeenranta', N'Finland'),
        (24, N'G''day, Mate', N'Wendy Mackenzie', N'Sydney', N'Australia'),
        (25, N'Ma Maison', N'Jean-Guy Lauzon', N'Montréal', N'Canada'),
        (26, N'Pasta Buttini s.r.l.', N'Giovanni Giudici', N'Salerno', N'Italy'),
        (27, N'Escargots Nouveaux', N'Marie Delamare', N'Montceau', N'France'),
        (28, N'Gai pâturage', N'Eliane Noz', N'Annecy', N'France'),
        (29, N'Forêts d''érables', N'Chantal Goulet', N'Ste-Hyacinthe', N'Canada');
    SET IDENTITY_INSERT dbo.Suppliers OFF;
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.Products)
BEGIN
    SET IDENTITY_INSERT dbo.Products ON;
    INSERT INTO dbo.Products (ProductID, ProductName, SupplierID, CategoryID, QuantityPerUnit, UnitPrice, UnitsInStock) VALUES
        (1, N'Chai', 1, 1, N'10 boxes x 20 bags', 18.00, 39),
        (2, N'Chang', 1, 1, N'24 - 12 oz bottles', 19.00, 17),
        (3, N'Aniseed Syrup', 1, 2, N'12 - 550 ml bottles', 10.00, 13),
        (4, N'Chef Anton''s Cajun Seasoning', 2, 2, N'48 - 6 oz jars', 22.00, 53),
        (5, N'Chef Anton''s Gumbo Mix', 2, 2, N'36 boxes', 21.35, 25),
        (6, N'Grandma''s Boysenberry Spread', 3, 2, N'12 - 8 oz jars', 25.00, 120),
        (7, N'Uncle Bob''s Organic Dried Pears', 3, 7, N'12 - 1 lb pkgs.', 30.00, 15),
        (8, N'Northwoods Cranberry Sauce', 3, 2, N'12 - 12 oz jars', 40.00, 60),
        (9, N'Mishi Kobe Niku', 4, 6, N'18 - 500 g pkgs.', 97.00, 29),
        (10, N'Ikura', 4, 8, N'12 - 200 ml jars', 31.00, 31),
        (11, N'Queso Cabrales', 5, 4, N'1 kg pkg.', 21.00, 22),
        (12, N'Queso Manchego La Pastora', 5, 4, N'10 - 500 g pkgs.', 38.00, 86),
        (13, N'Konbu', 6, 8, N'2 kg box', 6.00, 24),
        (14, N'Tofu', 6, 7, N'40 - 100 g pkgs.', 23.25, 35),
        (15, N'Genen Shouyu', 6, 2, N'24 - 250 ml bottles', 15.50, 39),
        (16, N'Pavlova', 7, 3, N'32 - 500 g boxes', 17.45, 29),
        (17, N'Alice Mutton', 7, 6, N'20 - 1 kg tins', 39.00, 40),
        (18, N'Carnarvon Tigers', 7, 8, N'16 kg pkg.', 62.50, 42),
        (19, N'Teatime Chocolate Biscuits', 8, 3, N'10 boxes x 12 pieces', 9.20, 25),
        (20, N'Sir Rodney''s Marmalade', 8, 3, N'30 gift boxes', 81.00, 40),
        (21, N'Sir Rodney''s Scones', 8, 3, N'24 pkgs. x 4 pieces', 10.00, 43),
        (22, N'Gustaf''s Knäckebröd', 9, 5, N'24 - 500 g pkgs.', 21.00, 104),
        (23, N'Tunnbröd', 9, 5, N'12 - 250 g pkgs.', 9.00, 61),
        (24, N'Guaraná Fantástica', 10, 1, N'12 - 355 ml cans', 4.50, 20),
        (25, N'NuNuCa Nuß-Nougat-Creme', 11, 3, N'20 - 450 g glasses', 14.00, 76),
        (26, N'Gumbär Gummibärchen', 11, 3, N'100 - 250 g bags', 31.23, 15),
        (27, N'Schoggi Schokolade', 11, 3, N'100 - 100 g pieces', 43.90, 49),
        (28, N'Rössle Sauerkraut', 12, 7, N'25 - 825 g cans', 45.60, 26),
        (29, N'Thüringer Rostbratwurst', 12, 6, N'50 bags x 30 sausgs.', 123.79, 30),
        (30, N'Nord-Ost Matjeshering', 13, 8, N'10 - 200 g glasses', 25.89, 10),
        (31, N'Gorgonzola Telino', 14, 4, N'12 - 100 g pkgs', 12.50, 35),
        (32, N'Mascarpone Fabioli', 14, 4, N'24 - 200 g pkgs.', 32.00, 29),
        (33, N'Geitost', 15, 4, N'500 g', 2.50, 112),
        (34, N'Sasquatch Ale', 16, 1, N'24 - 12 oz bottles', 14.00, 111),
        (35, N'Steeleye Stout', 16, 1, N'24 - 12 oz bottles', 18.00, 20),
        (36, N'Inlagd Sill', 17, 8, N'24 - 250 g jars', 19.00, 112),
        (37, N'Gravad lax', 17, 8, N'12 - 500 g pkgs.', 26.00, 11),
        (38, N'Côte de Blaye', 18, 1, N'12 - 75 cl bottles', 263.50, 17),
        (39, N'Chartreuse verte', 18, 1, N'750 cc per bottle', 18.00, 69),
        (40, N'Boston Crab Meat', 19, 8, N'24 - 4 oz tins', 18.40, 123),
        (41, N'Jack''s New England Clam Chowder', 19, 8, N'12 - 12 oz cans', 9.65, 85),
        (42, N'Singaporean Hokkien Fried Mee', 20, 5, N'32 - 1 kg pkgs.', 14.00, 26),
        (43, N'Ipoh Coffee', 20, 1, N'16 - 500 g tins', 46.00, 17),
        (44, N'Gula Malacca', 20, 2, N'20 - 2 kg bags', 19.45, 27),
        (45, N'Rogede sild', 21, 8, N'1k pkg.', 9.50, 50),
        (46, N'Spegesild', 21, 8, N'4 - 450 g glasses', 12.00, 95),
        (47, N'Zaanse koeken', 22, 3, N'10 - 4 oz boxes', 9.50, 36),
        (48, N'Chocolade', 22, 3, N'10 pkgs.', 12.75, 15),
        (49, N'Maxilaku', 23, 3, N'24 - 50 g pkgs.', 20.00, 10),
        (50, N'Valkoinen suklaa', 23, 3, N'12 - 100 g bars', 16.25, 65),
        (51, N'Manjimup Dried Apples', 24, 7, N'50 - 300 g pkgs.', 53.00, 20),
        (52, N'Filo Mix', 24, 5, N'16 - 2 kg boxes', 7.00, 38),
        (53, N'Perth Pasties', 24, 6, N'48 pieces', 32.80, 40),
        (54, N'Tourtière', 25, 6, N'16 pies', 7.45, 21),
        (55, N'Pâté chinois', 25, 6, N'24 boxes x 2 pies', 24.00, 115),
        (56, N'Gnocchi di nonna Alice', 26, 5, N'24 - 250 g pkgs.', 38.00, 21),
        (57, N'Ravioli Angelo', 26, 5, N'24 - 250 g pkgs.', 19.50, 36),
        (58, N'Escargots de Bourgogne', 27, 8, N'24 pieces', 13.25, 62),
        (59, N'Raclette Courdavault', 28, 4, N'5 kg pkg.', 55.00, 79),
        (60, N'Camembert Pierrot', 28, 4, N'15 - 300 g rounds', 34.00, 19),
        (61, N'Sirop d''érable', 29, 2, N'24 - 500 ml bottles', 28.50, 113),
        (62, N'Tarte au sucre', 29, 3, N'48 pies', 49.30, 17),
        (63, N'Vegie-spread', 7, 2, N'15 - 625 g jars', 43.90, 24),
        (64, N'Wimmers gute Semmelknödel', 12, 5, N'20 bags x 4 pieces', 33.25, 22),
        (65, N'Louisiana Fiery Hot Pepper Sauce', 2, 2, N'32 - 8 oz bottles', 21.05, 76),
        (66, N'Louisiana Hot Spiced Okra', 2, 2, N'24 - 8 oz jars', 17.00, 40),
        (67, N'Laughing Lumberjack Lager', 16, 1, N'24 - 12 oz bottles', 14.00, 52),
        (68, N'Scottish Longbreads', 8, 3, N'10 boxes x 8 pieces', 12.50, 60),
        (69, N'Gudbrandsdalsost', 15, 4, N'10 kg pkg.', 36.00, 26),
        (70, N'Outback Lager', 7, 1, N'24 - 355 ml bottles', 15.00, 15),
        (71, N'Flotemysost', 15, 4, N'10 - 500 g pkgs.', 21.50, 26),
        (72, N'Mozzarella di Giovanni', 14, 4, N'24 - 200 g pkgs.', 34.80, 14),
        (73, N'Röd Kaviar', 17, 8, N'24 - 150 g jars', 15.00, 101),
        (74, N'Longlife Tofu', 4, 7, N'5 kg pkg.', 10.00, 40),
        (75, N'Rhönbräu Klosterbier', 12, 1, N'24 - 0.5 l bottles', 7.75, 125),
        (76, N'Lakkalikööri', 23, 1, N'500 ml', 18.00, 57),
        (77, N'Original Frankfurter grüne Soße', 12, 2, N'12 boxes', 13.00, 32);
    SET IDENTITY_INSERT dbo.Products OFF;
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.Employees)
BEGIN
    SET IDENTITY_INSERT dbo.Employees ON;
    INSERT INTO dbo.Employees (EmployeeID, LastName, FirstName, Title, City, Country) VALUES
        (1, N'Davolio', N'Nancy', N'Sales Representative', N'Seattle', N'USA'),
        (2, N'Fuller', N'Andrew', N'Vice President, Sales', N'Tacoma', N'USA'),
        (3, N'Leverling', N'Janet', N'Sales Representative', N'Kirkland', N'USA'),
        (4, N'Peacock', N'Margaret', N'Sales Representative', N'Redmond', N'USA'),
        (5, N'Buchanan', N'Steven', N'Sales Manager', N'London', N'UK'),
        (6, N'Suyama', N'Michael', N'Sales Representative', N'London', N'UK'),
        (7, N'King', N'Robert', N'Sales Representative', N'London', N'UK'),
        (8, N'Callahan', N'Laura', N'Inside Sales Coordinator', N'Seattle', N'USA'),
        (9, N'Dodsworth', N'Anne', N'Sales Representative', N'London', N'UK');
    SET IDENTITY_INSERT dbo.Employees OFF;
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.Shippers)
BEGIN
    SET IDENTITY_INSERT dbo.Shippers ON;
    INSERT INTO dbo.Shippers (ShipperID, CompanyName, Phone) VALUES
        (1, N'Speedy Express', N'(503) 555-9831'),
        (2, N'United Package', N'(503) 555-3199'),
        (3, N'Federal Shipping', N'(503) 555-9931');
    SET IDENTITY_INSERT dbo.Shippers OFF;
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.Customers)
BEGIN
    INSERT INTO dbo.Customers (CustomerID, CompanyName, ContactName, City, Country) VALUES
        (N'ALFKI', N'Alfreds Futterkiste', N'Maria Anders', N'Berlin', N'Germany'),
        (N'ANATR', N'Ana Trujillo Emparedados', N'Ana Trujillo', N'México D.F.', N'Mexico'),
        (N'ANTON', N'Antonio Moreno Taquería', N'Antonio Moreno', N'México D.F.', N'Mexico'),
        (N'AROUT', N'Around the Horn', N'Thomas Hardy', N'London', N'UK'),
        (N'BERGS', N'Berglunds snabbköp', N'Christina Berglund', N'Luleå', N'Sweden'),
        (N'BLAUS', N'Blauer See Delikatessen', N'Hanna Moos', N'Mannheim', N'Germany'),
        (N'BLONP', N'Blondesddsl père et fils', N'Frédérique Citeaux', N'Strasbourg', N'France'),
        (N'BOLID', N'Bólido Comidas preparadas', N'Martín Sommer', N'Madrid', N'Spain'),
        (N'BONAP', N'Bon app''', N'Laurence Lebihan', N'Marseille', N'France'),
        (N'BOTTM', N'Bottom-Dollar Markets', N'Elizabeth Lincoln', N'Tsawassen', N'Canada'),
        (N'BSBEV', N'B''s Beverages', N'Victoria Ashworth', N'London', N'UK'),
        (N'CACTU', N'Cactus Comidas para llevar', N'Patricio Simpson', N'Buenos Aires', N'Argentina'),
        (N'CENTC', N'Centro comercial Moctezuma', N'Francisco Chang', N'México D.F.', N'Mexico'),
        (N'CHOPS', N'Chop-suey Chinese', N'Yang Wang', N'Bern', N'Switzerland'),
        (N'COMMI', N'Comércio Mineiro', N'Pedro Afonso', N'Sao Paulo', N'Brazil'),
        (N'CONSH', N'Consolidated Holdings', N'Elizabeth Brown', N'London', N'UK'),
        (N'DRACD', N'Drachenblut Delikatessen', N'Sven Ottlieb', N'Aachen', N'Germany'),
        (N'DUMON', N'Du monde entier', N'Janine Labrune', N'Nantes', N'France'),
        (N'EASTC', N'Eastern Connection', N'Ann Devon', N'London', N'UK'),
        (N'ERNSH', N'Ernst Handel', N'Roland Mendel', N'Graz', N'Austria'),
        (N'FAMIA', N'Familia Arquibaldo', N'Aria Cruz', N'Sao Paulo', N'Brazil'),
        (N'FISSA', N'FISSA Fabrica Inter. Salchichas', N'Diego Roel', N'Madrid', N'Spain'),
        (N'FOLIG', N'Folies gourmandes', N'Martine Rancé', N'Lille', N'France'),
        (N'FOLKO', N'Folk och fä HB', N'Maria Larsson', N'Bräcke', N'Sweden'),
        (N'FRANK', N'Frankenversand', N'Peter Franken', N'München', N'Germany'),
        (N'FRANR', N'France restauration', N'Carine Schmitt', N'Nantes', N'France'),
        (N'FRANS', N'Franchi S.p.A.', N'Paolo Accorti', N'Torino', N'Italy'),
        (N'FURIB', N'Furia Bacalhau e Frutos do Mar', N'Lino Rodriguez', N'Lisboa', N'Portugal'),
        (N'GALED', N'Galería del gastrónomo', N'Eduardo Saavedra', N'Barcelona', N'Spain'),
        (N'GODOS', N'Godos Cocina Típica', N'José Pedro Freyre', N'Sevilla', N'Spain'),
        (N'GOURL', N'Gourmet Lanchonetes', N'André Fonseca', N'Campinas', N'Brazil'),
        (N'GREAL', N'Great Lakes Food Market', N'Howard Snyder', N'Eugene', N'USA'),
        (N'GROSR', N'GROSELLA-Restaurante', N'Manuel Pereira', N'Caracas', N'Venezuela'),
        (N'HANAR', N'Hanari Carnes', N'Mario Pontes', N'Rio de Janeiro', N'Brazil'),
        (N'HILAA', N'HILARION-Abastos', N'Carlos Hernández', N'San Cristóbal', N'Venezuela'),
        (N'HUNGC', N'Hungry Coyote Import Store', N'Yoshi Latimer', N'Elgin', N'USA'),
        (N'HUNGO', N'Hungry Owl All-Night Grocers', N'Patricia McKenna', N'Cork', N'Ireland'),
        (N'ISLAT', N'Island Trading', N'Helen Bennett', N'Cowes', N'UK'),
        (N'KOENE', N'Königlich Essen', N'Philip Cramer', N'Brandenburg', N'Germany'),
        (N'LACOR', N'La corne d''abondance', N'Daniel Tonini', N'Versailles', N'France'),
        (N'LAMAI', N'La maison d''Asie', N'Annette Roulet', N'Toulouse', N'France'),
        (N'LAUGB', N'Laughing Bacchus Wine Cellars', N'Yoshi Tannamuri', N'Vancouver', N'Canada'),
        (N'LAZYK', N'Lazy K Kountry Store', N'John Steel', N'Walla Walla', N'USA'),
        (N'LEHMS', N'Lehmanns Marktstand', N'Renate Messner', N'Frankfurt a.M.', N'Germany'),
        (N'LETSS', N'Let''s Stop N Shop', N'Jaime Yorres', N'San Francisco', N'USA'),
        (N'LILAS', N'LILA-Supermercado', N'Carlos González', N'Barquisimeto', N'Venezuela'),
        (N'LINOD', N'LINO-Delicateses', N'Felipe Izquierdo', N'I. de Margarita', N'Venezuela'),
        (N'LONEP', N'Lonesome Pine Restaurant', N'Fran Wilson', N'Portland', N'USA'),
        (N'MAGAA', N'Magazzini Alimentari Riuniti', N'Giovanni Rovelli', N'Bergamo', N'Italy'),
        (N'MAISD', N'Maison Dewey', N'Catherine Dewey', N'Bruxelles', N'Belgium'),
        (N'MEREP', N'Mère Paillarde', N'Jean Fresnière', N'Montréal', N'Canada'),
        (N'MORGK', N'Morgenstern Gesundkost', N'Alexander Feuer', N'Leipzig', N'Germany'),
        (N'NORTS', N'North/South', N'Simon Crowther', N'London', N'UK'),
        (N'OCEAN', N'Océano Atlántico Ltda.', N'Yvonne Moncada', N'Buenos Aires', N'Argentina'),
        (N'OLDWO', N'Old World Delicatessen', N'Rene Phillips', N'Anchorage', N'USA'),
        (N'OTTIK', N'Ottilies Käseladen', N'Henriette Pfalzheim', N'Köln', N'Germany'),
        (N'PARIS', N'Paris spécialités', N'Marie Bertrand', N'Paris', N'France'),
        (N'PERIC', N'Pericles Comidas clásicas', N'Guillermo Fernández', N'México D.F.', N'Mexico'),
        (N'PICCO', N'Piccolo und mehr', N'Georg Pipps', N'Salzburg', N'Austria'),
        (N'PRINI', N'Princesa Isabel Vinhos', N'Isabel de Castro', N'Lisboa', N'Portugal'),
        (N'QUEDE', N'Que Delícia', N'Bernardo Batista', N'Rio de Janeiro', N'Brazil'),
        (N'QUEEN', N'Queen Cozinha', N'Lúcia Carvalho', N'Sao Paulo', N'Brazil'),
        (N'QUICK', N'QUICK-Stop', N'Horst Kloss', N'Cunewalde', N'Germany'),
        (N'RANCH', N'Rancho grande', N'Sergio Gutiérrez', N'Buenos Aires', N'Argentina'),
        (N'RATTC', N'Rattlesnake Canyon Grocery', N'Paula Wilson', N'Albuquerque', N'USA'),
        (N'REGGC', N'Reggiani Caseifici', N'Maurizio Moroni', N'Reggio Emilia', N'Italy'),
        (N'RICAR', N'Ricardo Adocicados', N'Janete Limeira', N'Rio de Janeiro', N'Brazil'),
        (N'RICSU', N'Richter Supermarkt', N'Michael Holz', N'Genève', N'Switzerland'),
        (N'ROMEY', N'Romero y tomillo', N'Alejandra Camino', N'Madrid', N'Spain'),
        (N'SANTG', N'Santé Gourmet', N'Jonas Bergulfsen', N'Stavern', N'Norway'),
        (N'SAVEA', N'Save-a-lot Markets', N'Jose Pavarotti', N'Boise', N'USA'),
        (N'SEVES', N'Seven Seas Imports', N'Hari Kumar', N'London', N'UK'),
        (N'SIMOB', N'Simons bistro', N'Jytte Petersen', N'Kobenhavn', N'Denmark'),
        (N'SPECD', N'Spécialités du monde', N'Dominique Perrier', N'Paris', N'France'),
        (N'SPLIR', N'Split Rail Beer & Ale', N'Art Braunschweiger', N'Lander', N'USA'),
        (N'SUPRD', N'Suprêmes délices', N'Pascale Cartrain', N'Charleroi', N'Belgium'),
        (N'THEBI', N'The Big Cheese', N'Liz Nixon', N'Portland', N'USA'),
        (N'THECR', N'The Cracker Box', N'Liu Wong', N'Butte', N'USA'),
        (N'TOMSP', N'Toms Spezialitäten', N'Karin Josephs', N'Münster', N'Germany'),
        (N'TORTU', N'Tortuga Restaurante', N'Miguel Angel Paolino', N'México D.F.', N'Mexico'),
        (N'TRADH', N'Tradição Hipermercados', N'Anabela Domingues', N'Sao Paulo', N'Brazil'),
        (N'TRAIH', N'Trail''s Head Gourmet Provisioners', N'Helvetius Nagy', N'Kirkland', N'USA'),
        (N'VAFFE', N'Vaffeljernet', N'Palle Ibsen', N'Århus', N'Denmark'),
        (N'VICTE', N'Victuailles en stock', N'Mary Saveley', N'Lyon', N'France'),
        (N'VINET', N'Vins et alcools Chevalier', N'Paul Henriot', N'Reims', N'France'),
        (N'WANDK', N'Die Wandernde Kuh', N'Rita Müller', N'Stuttgart', N'Germany'),
        (N'WARTH', N'Wartian Herkku', N'Pirkko Koskitalo', N'Oulu', N'Finland'),
        (N'WELLI', N'Wellington Importadora', N'Paula Parente', N'Resende', N'Brazil'),
        (N'WHITC', N'White Clover Markets', N'Karl Jablonski', N'Seattle', N'USA'),
        (N'WILMK', N'Wilman Kala', N'Matti Karttunen', N'Helsinki', N'Finland'),
        (N'WOLZA', N'Wolski Zajazd', N'Zbyszek Piestrzeniewicz', N'Warszawa', N'Poland');
END
GO

-- Deterministic set-based preload of 15,000 Orders (10248..25247) and 30,000 Order Details
IF NOT EXISTS (SELECT 1 FROM dbo.Orders)
BEGIN
    DECLARE @cust TABLE (rn INT PRIMARY KEY, CustomerID NCHAR(5), CompanyName NVARCHAR(60), City NVARCHAR(30), Country NVARCHAR(30));
    INSERT INTO @cust (rn, CustomerID, CompanyName, City, Country)
    SELECT ROW_NUMBER() OVER (ORDER BY CustomerID), CustomerID, CompanyName, City, Country FROM dbo.Customers;

    SET IDENTITY_INSERT dbo.Orders ON;
    ;WITH E1(N) AS (SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1 UNION ALL SELECT 1),
          E2(N) AS (SELECT 1 FROM E1 a CROSS JOIN E1 b),
          E4(N) AS (SELECT 1 FROM E2 a CROSS JOIN E2 b),
          Nums(n) AS (SELECT TOP (15000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) FROM E4)
    INSERT INTO dbo.Orders (OrderID, CustomerID, EmployeeID, OrderDate, RequiredDate, ShippedDate, ShipVia, Freight, ShipName, ShipCity, ShipCountry)
    SELECT 10247 + n.n,
           c.CustomerID,
           ((n.n - 1) % 9) + 1,
           DATEADD(MINUTE, n.n * 23, CAST('2024-01-01' AS DATETIME2)),
           DATEADD(DAY, 7, DATEADD(MINUTE, n.n * 23, CAST('2024-01-01' AS DATETIME2))),
           CASE WHEN n.n % 12 = 0 THEN NULL ELSE DATEADD(DAY, 2 + (n.n % 4), DATEADD(MINUTE, n.n * 23, CAST('2024-01-01' AS DATETIME2))) END,
           ((n.n - 1) % 3) + 1,
           CAST(((n.n * 17) % 25000) / 100.0 + 1.50 AS MONEY),
           c.CompanyName,
           c.City,
           c.Country
    FROM Nums n
    JOIN @cust c ON c.rn = ((n.n - 1) % 91) + 1;
    SET IDENTITY_INSERT dbo.Orders OFF;

    -- Two line items per order using real Northwind products (ProductIDs 4..77, leaving 1..3 for lock/deadlock demos)
    INSERT INTO dbo.[Order Details] (OrderID, ProductID, UnitPrice, Quantity, Discount)
    SELECT o.OrderID, p.ProductID, p.UnitPrice, 1 + ((o.OrderID * 7) % 40), CASE WHEN o.OrderID % 5 = 0 THEN 0.05 ELSE 0 END
    FROM dbo.Orders o
    JOIN dbo.Products p ON p.ProductID = ((o.OrderID * 3) % 74) + 4;

    INSERT INTO dbo.[Order Details] (OrderID, ProductID, UnitPrice, Quantity, Discount)
    SELECT o.OrderID, p.ProductID, p.UnitPrice, 1 + ((o.OrderID * 11) % 25), CASE WHEN o.OrderID % 8 = 0 THEN 0.10 ELSE 0 END
    FROM dbo.Orders o
    JOIN dbo.Products p ON p.ProductID = (((o.OrderID * 3) + 13) % 74) + 4;
END
GO

UPDATE STATISTICS dbo.Orders;
UPDATE STATISTICS dbo.[Order Details];
UPDATE STATISTICS dbo.Products;
GO
