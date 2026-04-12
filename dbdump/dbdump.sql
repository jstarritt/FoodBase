-- MySQL dump 10.13  Distrib 8.0.45, for Linux (x86_64)
--
-- Host: localhost    Database: brwish
-- ------------------------------------------------------
-- Server version	8.0.45-0ubuntu0.24.04.1

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Table structure for table `apilogs`
--

DROP TABLE IF EXISTS `apilogs`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `apilogs` (
  `logid` bigint NOT NULL AUTO_INCREMENT,
  `createdutc` datetime(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `level` varchar(10) NOT NULL,
  `category` varchar(50) NOT NULL,
  `message` varchar(1000) NOT NULL,
  `exceptiontype` varchar(255) DEFAULT NULL,
  `stacktrace` longtext,
  `requestid` char(36) DEFAULT NULL,
  `method` varchar(10) DEFAULT NULL,
  `path` varchar(255) DEFAULT NULL,
  `statuscode` smallint DEFAULT NULL,
  `userid` int DEFAULT NULL,
  `userguid` char(36) DEFAULT NULL,
  `ipaddress` varchar(45) DEFAULT NULL,
  `contextjson` longtext,
  PRIMARY KEY (`logid`),
  KEY `ix_apilogs_createdutc` (`createdutc`),
  KEY `ix_apilogs_level_createdutc` (`level`,`createdutc`),
  KEY `ix_apilogs_requestid` (`requestid`),
  KEY `ix_apilogs_status_createdutc` (`statuscode`,`createdutc`),
  KEY `ix_apilogs_userguid_createdutc` (`userguid`,`createdutc`),
  KEY `ix_apilogs_userid` (`userid`),
  CONSTRAINT `fk_apilogs_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`userid`)
) ENGINE=InnoDB AUTO_INCREMENT=4 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `loginattempts`
--

DROP TABLE IF EXISTS `loginattempts`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `loginattempts` (
  `attemptid` int NOT NULL AUTO_INCREMENT,
  `userid` int DEFAULT NULL,
  `username` varchar(100) DEFAULT NULL,
  `ipaddress` varchar(45) NOT NULL,
  `attempttime` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `success` tinyint NOT NULL DEFAULT '0',
  `failreason` varchar(200) DEFAULT NULL,
  PRIMARY KEY (`attemptid`),
  KEY `fk_loginattempts_userid` (`userid`),
  CONSTRAINT `fk_loginattempts_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`userid`)
) ENGINE=InnoDB AUTO_INCREMENT=56 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `registrationattempts`
--

DROP TABLE IF EXISTS `registrationattempts`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `registrationattempts` (
  `attemptid` bigint NOT NULL AUTO_INCREMENT,
  `emailaddress` varchar(100) DEFAULT NULL,
  `username` varchar(30) DEFAULT NULL,
  `ipaddress` varchar(45) NOT NULL,
  `attempttime` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `success` tinyint NOT NULL DEFAULT '0',
  `failreason` varchar(200) DEFAULT NULL,
  PRIMARY KEY (`attemptid`),
  KEY `ix_registrationattempts_ip_time` (`ipaddress`,`attempttime`),
  KEY `ix_registrationattempts_email_time` (`emailaddress`,`attempttime`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `users`
--

DROP TABLE IF EXISTS `users`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `users` (
  `userid` int NOT NULL AUTO_INCREMENT,
  `emailaddress` varchar(100) DEFAULT NULL,
  `username` varchar(30) DEFAULT NULL,
  `password` varchar(255) DEFAULT NULL,
  `lastlogin` datetime DEFAULT NULL,
  `createddate` datetime DEFAULT NULL,
  `userguid` char(36) NOT NULL,
  `firstname` varchar(50) DEFAULT NULL,
  `lastname` varchar(50) DEFAULT NULL,
  `isactive` tinyint DEFAULT '1',
  `isverified` tinyint NOT NULL DEFAULT '1',
  `verificationcode` varchar(20) DEFAULT NULL,
  `verificationcodeexpiresutc` datetime DEFAULT NULL,
  `verificationcodesentutc` datetime DEFAULT NULL,
  `loginforbiddenuntil` datetime DEFAULT NULL,
  PRIMARY KEY (`userid`),
  UNIQUE KEY `ux_users_username` (`username`),
  UNIQUE KEY `ux_users_emailaddress` (`emailaddress`)
) ENGINE=InnoDB AUTO_INCREMENT=14 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `usertokens`
--

DROP TABLE IF EXISTS `usertokens`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `usertokens` (
  `tokenid` int NOT NULL AUTO_INCREMENT,
  `userid` int NOT NULL,
  `jti` char(36) NOT NULL,
  `refreshtoken` char(36) NOT NULL,
  `expires` datetime NOT NULL,
  `issued` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `refresheddate` datetime DEFAULT NULL,
  `isactive` tinyint DEFAULT '1',
  PRIMARY KEY (`tokenid`),
  UNIQUE KEY `ux_usertokens_refreshtoken` (`refreshtoken`),
  UNIQUE KEY `jti_UNIQUE` (`jti`),
  KEY `fk_usertokens_userid` (`userid`),
  CONSTRAINT `fk_usertokens_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`userid`)
) ENGINE=InnoDB AUTO_INCREMENT=78 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-04-12  0:04:09
