-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
--
-- Host: db-prd-02.corvane.lab    Database: corvane_ops
-- ------------------------------------------------------
-- Server version	8.0.36

/*!40101 SET NAMES utf8mb4 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;

--
-- Table structure for table `employees`
--

DROP TABLE IF EXISTS `employees`;
CREATE TABLE `employees` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `department` varchar(64) DEFAULT NULL,
  `password_hash` char(60) NOT NULL,
  `mfa_enabled` tinyint(1) DEFAULT '1',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `employees` WRITE;
INSERT INTO `employees` VALUES (1,'j.harper','Operations','$2b$12$e2bfbb1d6640770b500dede9ae7688303423b34deca47c9f04959',1),
(2,'m.okafor','Finance','$2b$12$c0161e87f6a20e94aef92fa59526a9011d6ff439e85e74f6e67b2',1),
(3,'t.lindqvist','IT','$2b$12$2ad6210107101bcec0ad2c76217d8a9ad25fac9e3587e2075c0e6',1),
(4,'r.ramos','Warehouse','$2b$12$7024fed38a53a26deda5f16133acd795a06b6f356bece0163bc7c',1),
(5,'a.novak','Sales','$2b$12$e9f344d9d8b346b58a9ccdf33710c8120d64a25f512dfb6029fd9',1),
(6,'svc-backup','Service','$2b$12$11a5c25bb0f6276cc1d2da7a012920bb1c5d493674dd7f6c1b506',0),
(7,'svc-integration','Service','$2b$12$f443dad356d6ffbef704d87e4ea9d9e483decfc25b8c90d9711b7',0);
UNLOCK TABLES;

--
-- Table structure for table `api_credentials`
--

DROP TABLE IF EXISTS `api_credentials`;
CREATE TABLE `api_credentials` (
  `id` int NOT NULL AUTO_INCREMENT,
  `service` varchar(64) NOT NULL,
  `endpoint` varchar(255) NOT NULL,
  `api_key` varchar(128) NOT NULL,
  `owner` varchar(64) DEFAULT NULL,
  `status` varchar(16) DEFAULT 'active',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `api_credentials` WRITE;
INSERT INTO `api_credentials` VALUES (1,'warehouse-sync','http://ops-portal.corvane.lab:8080/api/v1/integrations/status','CYBERTRAP-FAKE-KEY-001','svc-integration','active'),
(2,'carrier-tracking','https://tracking.partner.example/v2','revoked-2026-07-01','svc-integration','revoked');
UNLOCK TABLES;

--
-- Table structure for table `shipments`
--

DROP TABLE IF EXISTS `shipments`;
CREATE TABLE `shipments` (
  `ref` varchar(16) NOT NULL,
  `customer_id` varchar(16) NOT NULL,
  `origin` varchar(64),
  `destination` varchar(64),
  `status` varchar(16),
  PRIMARY KEY (`ref`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `shipments` WRITE;
INSERT INTO `shipments` VALUES ('SHP-88001','CUS-10435','Northgate','Westbrook','delivered'),
('SHP-88002','CUS-10415','Riverton','Riverton','held'),
('SHP-88003','CUS-10435','Millbrook','Northgate','held'),
('SHP-88004','CUS-10421','Eastfield','Lakemoor','delivered'),
('SHP-88005','CUS-10436','Riverton','Westbrook','held'),
('SHP-88006','CUS-10434','Ashby','Riverton','in_transit'),
('SHP-88007','CUS-10416','Millbrook','Riverton','delivered'),
('SHP-88008','CUS-10433','Eastfield','Northgate','held'),
('SHP-88009','CUS-10415','Westbrook','Ashby','delivered'),
('SHP-88010','CUS-10424','Ashby','Millbrook','customs'),
('SHP-88011','CUS-10436','Millbrook','Westbrook','delivered'),
('SHP-88012','CUS-10411','Northgate','Eastfield','customs'),
('SHP-88013','CUS-10401','Ashby','Northgate','in_transit'),
('SHP-88014','CUS-10412','Lakemoor','Westbrook','held'),
('SHP-88015','CUS-10435','Westbrook','Eastfield','in_transit'),
('SHP-88016','CUS-10402','Port Calder','Westbrook','in_transit'),
('SHP-88017','CUS-10426','Northgate','Eastfield','in_transit'),
('SHP-88018','CUS-10406','Eastfield','Northgate','held'),
('SHP-88019','CUS-10436','Westbrook','Westbrook','in_transit'),
('SHP-88020','CUS-10438','Port Calder','Eastfield','held'),
('SHP-88021','CUS-10419','Westbrook','Ashby','delivered'),
('SHP-88022','CUS-10425','Port Calder','Riverton','customs'),
('SHP-88023','CUS-10428','Ashby','Eastfield','in_transit'),
('SHP-88024','CUS-10412','Ashby','Eastfield','delivered'),
('SHP-88025','CUS-10402','Lakemoor','Riverton','held');
UNLOCK TABLES;

/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
-- Dump completed on 2026-10-14  9:12:44
