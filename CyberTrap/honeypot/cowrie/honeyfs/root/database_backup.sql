-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
-- Host: db-prd-02.corvane.lab    Database: corvane_ops
-- ------------------------------------------------------
DROP TABLE IF EXISTS `employees`;
CREATE TABLE `employees` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `department` varchar(64) DEFAULT NULL,
  `password_hash` char(60) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
INSERT INTO `employees` VALUES
(1,'j.harper','Operations','$2b$12$7d0f3c1a9e5b2d4c6f8a0b1c3d5e7f9a1b3c5d7e9f0a2b4c6d8e0f1a3'),
(2,'m.okafor','Finance','$2b$12$c4e6a8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d'),
(3,'t.lindqvist','IT','$2b$12$1f3e5d7c9b0a2f4e6d8c0b1a3f5e7d9c1b3a5f7e9d0c2b4a6f8e0d1c3');
-- Dump completed on 2026-10-14  9:12:44
