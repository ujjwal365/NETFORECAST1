/*
===============================================================================
NETFORECASTAI - COMPLETE MYSQL WORKBENCH SCRIPT
Project: AI-Based Network Attack Forecasting System from Network Traffic Data
Database: NetForecastAIDB
Compatibility: MySQL 8.0.16+ (CHECK constraints enforced)

This script contains:
  1. Database and 13-table BCNF schema (Phase 3)
  2. Sample data (Phase 3)
  3. Eight applied stored programs (Phase 4):
       - 2 cursor-based procedures
       - 2 stored procedures
       - 2 stored functions
       - 2 triggers
  4. Demonstration calls and verification queries

WARNING: The first section drops NetForecastAIDB if it already exists.
Run the complete script in a fresh MySQL Workbench query tab.
===============================================================================
*/

DROP DATABASE IF EXISTS NetForecastAIDB;
CREATE DATABASE NetForecastAIDB;
USE NetForecastAIDB;

-- ============================================================================
-- PHASE 3: CREATE THE 13 BCNF TABLES
-- ============================================================================

CREATE TABLE Network_Segment (
    Segment_ID INT AUTO_INCREMENT PRIMARY KEY,
    Segment_Name VARCHAR(60) NOT NULL,
    Subnet_CIDR VARCHAR(20) NOT NULL,
    Criticality_Tier VARCHAR(10) NOT NULL,
    Security_Lead VARCHAR(80),
    CONSTRAINT uq_segment_name UNIQUE (Segment_Name),
    CONSTRAINT chk_segment_tier
        CHECK (Criticality_Tier IN ('Low', 'Medium', 'High', 'Critical'))
) ENGINE=InnoDB;

CREATE TABLE Monitored_Host (
    Host_ID INT AUTO_INCREMENT PRIMARY KEY,
    Hostname VARCHAR(100) NOT NULL,
    Host_IP VARCHAR(45) NOT NULL,
    MAC_Address CHAR(17) NOT NULL,
    OS_Family VARCHAR(20) NOT NULL,
    Host_Role VARCHAR(30) NOT NULL,
    Onboarding_Date DATE NOT NULL DEFAULT (CURRENT_DATE),
    Segment_ID INT NOT NULL,
    CONSTRAINT uq_host_ip UNIQUE (Host_IP),
    CONSTRAINT chk_host_os
        CHECK (OS_Family IN ('Linux', 'Windows', 'BSD', 'NetworkOS')),
    CONSTRAINT fk_host_segment
        FOREIGN KEY (Segment_ID) REFERENCES Network_Segment(Segment_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE Capture_Sensor (
    Sensor_ID INT AUTO_INCREMENT PRIMARY KEY,
    Sensor_Name VARCHAR(80) NOT NULL,
    Sensor_Serial_No VARCHAR(30) NOT NULL,
    Interface_Name VARCHAR(20) NOT NULL,
    Sampling_Rate_Hz INT NOT NULL,
    Sensor_Status VARCHAR(15) NOT NULL DEFAULT 'Online',
    Segment_ID INT NOT NULL,
    CONSTRAINT uq_sensor_serial UNIQUE (Sensor_Serial_No),
    CONSTRAINT chk_sensor_rate CHECK (Sampling_Rate_Hz > 0),
    CONSTRAINT chk_sensor_status
        CHECK (Sensor_Status IN ('Online', 'Degraded', 'Offline')),
    CONSTRAINT fk_sensor_segment
        FOREIGN KEY (Segment_ID) REFERENCES Network_Segment(Segment_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE Security_Analyst (
    Analyst_ID INT AUTO_INCREMENT PRIMARY KEY,
    Analyst_Name VARCHAR(100) NOT NULL,
    Email VARCHAR(100) NOT NULL,
    Certification_Code VARCHAR(25),
    Role_Level VARCHAR(20) NOT NULL,
    Segment_ID INT NOT NULL,
    CONSTRAINT uq_analyst_cert UNIQUE (Certification_Code),
    CONSTRAINT chk_analyst_role
        CHECK (Role_Level IN ('Tier-1 SOC', 'Tier-2 SOC', 'Threat Hunter', 'SOC Lead')),
    CONSTRAINT fk_analyst_segment
        FOREIGN KEY (Segment_ID) REFERENCES Network_Segment(Segment_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE Analyst_Shift (
    Analyst_ID INT NOT NULL,
    Day_Of_Week VARCHAR(9) NOT NULL,
    Start_Time TIME NOT NULL,
    End_Time TIME NOT NULL,
    CONSTRAINT pk_analyst_shift PRIMARY KEY (Analyst_ID, Day_Of_Week, Start_Time),
    CONSTRAINT chk_shift_day CHECK
        (Day_Of_Week IN ('Monday', 'Tuesday', 'Wednesday', 'Thursday',
                         'Friday', 'Saturday', 'Sunday')),
    CONSTRAINT chk_shift_time CHECK (End_Time > Start_Time),
    CONSTRAINT fk_shift_analyst
        FOREIGN KEY (Analyst_ID) REFERENCES Security_Analyst(Analyst_ID)
        ON UPDATE CASCADE ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE AI_Model (
    Model_ID INT AUTO_INCREMENT PRIMARY KEY,
    Model_Name VARCHAR(60) NOT NULL,
    Architecture_Type VARCHAR(25) NOT NULL,
    Training_Dataset VARCHAR(60) NOT NULL,
    Precision_Score DECIMAL(5,4) NOT NULL,
    Is_Active BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_model_name UNIQUE (Model_Name),
    CONSTRAINT chk_model_arch
        CHECK (Architecture_Type IN ('LSTM', 'Transformer', 'GraphNN', 'Autoencoder')),
    CONSTRAINT chk_model_prec
        CHECK (Precision_Score > 0 AND Precision_Score <= 1.0000)
) ENGINE=InnoDB;

CREATE TABLE Inference_Batch (
    Batch_ID INT AUTO_INCREMENT PRIMARY KEY,
    Analyst_ID INT NOT NULL,
    Sensor_ID INT NOT NULL,
    Window_Start DATETIME NOT NULL,
    Window_End DATETIME,
    Batch_Status VARCHAR(15) NOT NULL DEFAULT 'Queued',
    Packets_Processed BIGINT,
    CONSTRAINT chk_batch_status
        CHECK (Batch_Status IN ('Queued', 'Running', 'Completed', 'Failed')),
    CONSTRAINT chk_batch_pkts CHECK (Packets_Processed IS NULL OR Packets_Processed >= 0),
    CONSTRAINT chk_batch_time
        CHECK (Window_End IS NULL OR Window_End > Window_Start),
    CONSTRAINT fk_batch_analyst
        FOREIGN KEY (Analyst_ID) REFERENCES Security_Analyst(Analyst_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_batch_sensor
        FOREIGN KEY (Sensor_ID) REFERENCES Capture_Sensor(Sensor_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE Traffic_Flow (
    Flow_ID INT AUTO_INCREMENT PRIMARY KEY,
    Host_ID INT NOT NULL,
    Batch_ID INT,
    Src_IP VARCHAR(45) NOT NULL,
    Dst_IP VARCHAR(45) NOT NULL,
    Dst_Port INT NOT NULL,
    Protocol VARCHAR(10) NOT NULL,
    Byte_Count BIGINT NOT NULL,
    Packet_Count BIGINT NOT NULL,
    Flow_Duration_Ms BIGINT NOT NULL,
    Capture_Timestamp DATETIME NOT NULL,
    CONSTRAINT chk_flow_bytes CHECK (Byte_Count > 0),
    CONSTRAINT chk_flow_packets CHECK (Packet_Count > 0),
    CONSTRAINT chk_flow_duration CHECK (Flow_Duration_Ms >= 0),
    CONSTRAINT chk_flow_port CHECK (Dst_Port BETWEEN 0 AND 65535),
    CONSTRAINT fk_flow_host
        FOREIGN KEY (Host_ID) REFERENCES Monitored_Host(Host_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_flow_batch
        FOREIGN KEY (Batch_ID) REFERENCES Inference_Batch(Batch_ID)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE Attack_Forecast (
    Flow_ID INT NOT NULL,
    Model_ID INT NOT NULL,
    Attack_Category VARCHAR(60) NOT NULL,
    Predicted_Probability DECIMAL(5,4) NOT NULL,
    Risk_Severity VARCHAR(15),
    Forecast_Horizon_Min INT NOT NULL,
    Forecast_Timestamp DATETIME NOT NULL,
    CONSTRAINT pk_attack_forecast PRIMARY KEY (Flow_ID, Model_ID),
    CONSTRAINT chk_forecast_probability
        CHECK (Predicted_Probability BETWEEN 0.0000 AND 1.0000),
    CONSTRAINT chk_forecast_severity
        CHECK (Risk_Severity IN ('Low', 'Medium', 'High', 'Critical')),
    CONSTRAINT chk_forecast_horizon CHECK (Forecast_Horizon_Min > 0),
    CONSTRAINT fk_forecast_flow
        FOREIGN KEY (Flow_ID) REFERENCES Traffic_Flow(Flow_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_forecast_model
        FOREIGN KEY (Model_ID) REFERENCES AI_Model(Model_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE Mitigation_Gateway (
    Gateway_ID INT AUTO_INCREMENT PRIMARY KEY,
    Gateway_Name VARCHAR(60) NOT NULL,
    Gateway_Type VARCHAR(15) NOT NULL,
    Max_Throughput_Gbps DECIMAL(6,2) NOT NULL,
    Management_IP VARCHAR(45) NOT NULL,
    Firmware_Version VARCHAR(30) NOT NULL,
    Segment_ID INT NOT NULL,
    CONSTRAINT fk_gateway_segment
        FOREIGN KEY (Segment_ID) REFERENCES Network_Segment(Segment_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE Blocking_Rule (
    Flow_ID INT NOT NULL,
    Rule_Seq_No INT NOT NULL,
    Gateway_ID INT NOT NULL,
    Action_Type VARCHAR(20) NOT NULL,
    TTL_Seconds INT NOT NULL,
    Applied_Timestamp DATETIME NOT NULL,
    CONSTRAINT pk_blocking_rule PRIMARY KEY (Flow_ID, Rule_Seq_No),
    CONSTRAINT uq_br_flow UNIQUE (Flow_ID),
    CONSTRAINT chk_rule_action
        CHECK (Action_Type IN ('DROP_IP', 'QUARANTINE', 'RATE_LIMIT')),
    -- TTL positivity is validated by the Phase 4 AFTER UPDATE audit trigger.
    CONSTRAINT fk_rule_flow
        FOREIGN KEY (Flow_ID) REFERENCES Traffic_Flow(Flow_ID)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT fk_rule_gateway
        FOREIGN KEY (Gateway_ID) REFERENCES Mitigation_Gateway(Gateway_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE Threat_Auditor (
    Auditor_ID INT AUTO_INCREMENT PRIMARY KEY,
    Auditor_Name VARCHAR(100) NOT NULL,
    Clearance_Level VARCHAR(30) NOT NULL,
    Compliance_Unit VARCHAR(60) NOT NULL,
    Email VARCHAR(100) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE Gateway_Audit (
    Auditor_ID INT NOT NULL,
    Gateway_ID INT NOT NULL,
    Audit_Date DATETIME NOT NULL,
    Hardening_Score DECIMAL(5,2) NOT NULL,
    Audit_Remarks VARCHAR(255),
    CONSTRAINT pk_gateway_audit PRIMARY KEY (Auditor_ID, Gateway_ID, Audit_Date),
    CONSTRAINT chk_hardening_score CHECK (Hardening_Score BETWEEN 0 AND 100),
    CONSTRAINT fk_audit_auditor
        FOREIGN KEY (Auditor_ID) REFERENCES Threat_Auditor(Auditor_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_audit_gateway
        FOREIGN KEY (Gateway_ID) REFERENCES Mitigation_Gateway(Gateway_ID)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================================
-- PHASE 3: INSERT SAMPLE DATA
-- ============================================================================

INSERT INTO Network_Segment
    (Segment_ID, Segment_Name, Subnet_CIDR, Criticality_Tier, Security_Lead)
VALUES
    (1, 'Core-DataCenter-VLAN', '10.10.0.0/16', 'Critical', 'Vikramaditya Nair'),
    (2, 'DMZ-Web-Tier', '172.16.10.0/24', 'High', 'Priya Malhotra'),
    (3, 'Campus-Research-LAN', '192.168.40.0/22', 'Medium', NULL);

INSERT INTO Monitored_Host
    (Host_ID, Hostname, Host_IP, MAC_Address, OS_Family, Host_Role, Onboarding_Date, Segment_ID)
VALUES
    (1, 'db-cluster-primary.internal', '10.10.1.15', '00:1B:44:11:3A:B7', 'Linux', 'Database Server', '2026-01-12', 1),
    (2, 'auth-ldap-01.internal', '10.10.2.20', '00:1B:44:11:3A:C2', 'Linux', 'Identity Provider', '2026-02-04', 1),
    (3, 'api-gateway-dmz.edge', '172.16.10.5', '00:1B:44:11:3B:09', 'Linux', 'Reverse Proxy', '2026-03-10', 2),
    (4, 'telemetry-node-04.lab', '192.168.41.8', '00:1B:44:11:3C:44', 'Windows', 'Compute Node', '2026-04-02', 3);

INSERT INTO Capture_Sensor
    (Sensor_ID, Sensor_Name, Sensor_Serial_No, Interface_Name, Sampling_Rate_Hz, Sensor_Status, Segment_ID)
VALUES
    (1, 'TAP-Core-Spine-01', 'NET-TAP-9001', 'eth0', 10000, 'Online', 1),
    (2, 'TAP-DMZ-Edge-02', 'NET-TAP-9002', 'ens3', 5000, 'Online', 2),
    (3, 'TAP-Campus-Agg-03', 'NET-TAP-9003', 'eth1', 2500, 'Degraded', 3);

INSERT INTO Security_Analyst
    (Analyst_ID, Analyst_Name, Email, Certification_Code, Role_Level, Segment_ID)
VALUES
    (1, 'Aarav Sharma', 'aarav.sharma@netforecast.io', 'CISSP-88412', 'SOC Lead', 1),
    (2, 'Nandini Verma', 'nandini.verma@netforecast.io', NULL, 'Tier-1 SOC', 2),
    (3, 'Rohan Kulkarni', 'rohan.kulkarni@netforecast.io', 'OSCP-44109', 'Threat Hunter', 1);

INSERT INTO Analyst_Shift (Analyst_ID, Day_Of_Week, Start_Time, End_Time)
VALUES
    (1, 'Monday', '08:00:00', '16:00:00'),
    (1, 'Wednesday', '14:00:00', '22:00:00'),
    (2, 'Saturday', '10:00:00', '18:00:00'),
    (3, 'Friday', '09:00:00', '17:00:00');

INSERT INTO AI_Model
    (Model_ID, Model_Name, Architecture_Type, Training_Dataset, Precision_Score, Is_Active)
VALUES
    (1, 'TemporalFlow-LSTM-v3', 'LSTM', 'CIC-IDS2017', 0.9740, TRUE),
    (2, 'PacketGraph-GNN-v2', 'GraphNN', 'UNSW-NB15', 0.9615, TRUE),
    (3, 'ZeroDay-AutoEnc-v1', 'Autoencoder', 'CSE-CIC-2018', 0.9380, FALSE);

INSERT INTO Inference_Batch
    (Batch_ID, Analyst_ID, Sensor_ID, Window_Start, Window_End, Batch_Status, Packets_Processed)
VALUES
    (1, 1, 1, '2026-11-10 10:00:00', '2026-11-10 10:15:00', 'Completed', 1482000),
    (2, 3, 2, '2026-11-11 09:00:00', NULL, 'Running', 642500),
    (3, 2, 3, '2026-11-12 11:00:00', NULL, 'Queued', NULL);

INSERT INTO Traffic_Flow
    (Flow_ID, Host_ID, Batch_ID, Src_IP, Dst_IP, Dst_Port, Protocol,
     Byte_Count, Packet_Count, Flow_Duration_Ms, Capture_Timestamp)
VALUES
    (1, 1, 1, '185.220.101.4', '10.10.1.15', 3306, 'TCP', 485200, 4120, 1850, '2026-11-10 10:04:12'),
    (2, 2, 1, '10.10.5.44', '10.10.2.20', 389, 'TCP', 24800, 190, 420, '2026-11-10 10:07:35'),
    (3, 3, 2, '45.133.1.92', '172.16.10.5', 443, 'TCP', 920400, 8950, 3200, '2026-11-11 09:03:50'),
    (4, 4, NULL, '192.168.42.19', '192.168.41.8', 53, 'UDP', 4200, 32, 95, '2026-11-12 08:15:00'),
    (5, 1, 1, '91.240.118.17', '10.10.1.15', 22, 'TCP', 762000, 6840, 2910, '2026-11-10 10:11:08');

INSERT INTO Attack_Forecast
    (Flow_ID, Model_ID, Attack_Category, Predicted_Probability, Risk_Severity,
     Forecast_Horizon_Min, Forecast_Timestamp)
VALUES
    (1, 1, 'SQL-Injection-Burst', 0.9620, 'Critical', 15, '2026-11-10 10:15:05'),
    (2, 1, 'Benign-LDAP-Sync', 0.0410, 'Low', 30, '2026-11-10 10:15:06'),
    (3, 1, 'DDoS-SYN-Flood', 0.8850, 'High', 10, '2026-11-11 09:05:12'),
    (3, 2, 'Botnet-C2-Beacon', 0.8420, 'High', 10, '2026-11-11 09:05:14');

INSERT INTO Mitigation_Gateway
    (Gateway_ID, Gateway_Name, Gateway_Type, Max_Throughput_Gbps,
     Management_IP, Firmware_Version, Segment_ID)
VALUES
    (1, 'Core-NGFW-PaloAlto-01', 'NGFW', 40.00, '10.10.254.1', 'PAN-OS-11.1', 1),
    (2, 'DMZ-WAF-Cluster-02', 'WAF', 20.00, '172.16.254.2', 'ModSec-3.0.12', 2);

INSERT INTO Blocking_Rule
    (Flow_ID, Rule_Seq_No, Gateway_ID, Action_Type, TTL_Seconds, Applied_Timestamp)
VALUES
    (1, 1, 1, 'DROP_IP', 3600, '2026-11-10 10:15:10'),
    (5, 1, 1, 'QUARANTINE', 7200, '2026-11-10 10:15:15');

INSERT INTO Threat_Auditor
    (Auditor_ID, Auditor_Name, Clearance_Level, Compliance_Unit, Email)
VALUES
    (1, 'Meenakshi Iyer', 'Principal', 'CERT-In Compliance', 'meenakshi.iyer@netforecast.io'),
    (2, 'Arjun Menon', 'Senior', 'Network Security Audit', 'arjun.menon@netforecast.io');

INSERT INTO Gateway_Audit
    (Auditor_ID, Gateway_ID, Audit_Date, Hardening_Score, Audit_Remarks)
VALUES
    (1, 1, '2026-11-13 09:00:00', 94.50, 'Core gateway passed critical-segment hardening review'),
    (2, 2, '2026-11-13 10:00:00', 88.00, 'DMZ gateway passed high-segment hardening review'),
    (1, 2, '2026-11-14 09:00:00', 88.00, 'Follow-up audit completed');

-- ============================================================================
-- PHASE 4: SUPPORTING AUDIT TABLE FOR TRIGGER 2
-- ============================================================================

CREATE TABLE IF NOT EXISTS Blocking_Rule_Audit_Log (
    Audit_Log_ID INT AUTO_INCREMENT PRIMARY KEY,
    Flow_ID INT NOT NULL,
    Rule_Seq_No INT NOT NULL,
    Old_Gateway_ID INT NOT NULL,
    New_Gateway_ID INT NOT NULL,
    Old_Action_Type VARCHAR(20) NOT NULL,
    New_Action_Type VARCHAR(20) NOT NULL,
    Old_TTL_Seconds INT NOT NULL,
    New_TTL_Seconds INT NOT NULL,
    Modified_By VARCHAR(100) NOT NULL,
    Modified_At DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ============================================================================
-- PHASE 4: CURSOR PROCEDURE 1
-- ============================================================================
DROP PROCEDURE IF EXISTS sp_Generate_HighRisk_Mitigation_Queue;

DELIMITER //
CREATE PROCEDURE sp_Generate_HighRisk_Mitigation_Queue()
BEGIN
    DECLARE v_flow_id INT;
    DECLARE v_hostname VARCHAR(100);
    DECLARE v_attack_cat VARCHAR(60);
    DECLARE v_prob DECIMAL(5,4);
    DECLARE v_severity VARCHAR(15);
    DECLARE v_gateway_id INT;
    DECLARE v_rec_action VARCHAR(30);
    DECLARE v_done INT DEFAULT 0;

    DECLARE cur_unmitigated CURSOR FOR
        SELECT af.Flow_ID, mh.Hostname, af.Attack_Category,
               af.Predicted_Probability, af.Risk_Severity, mg.Gateway_ID
        FROM Attack_Forecast af
        JOIN Traffic_Flow tf ON tf.Flow_ID = af.Flow_ID
        JOIN Monitored_Host mh ON mh.Host_ID = tf.Host_ID
        JOIN Network_Segment ns ON ns.Segment_ID = mh.Segment_ID
        LEFT JOIN Mitigation_Gateway mg ON mg.Segment_ID = ns.Segment_ID
        LEFT JOIN Blocking_Rule br ON br.Flow_ID = af.Flow_ID
        WHERE af.Risk_Severity IN ('High', 'Critical')
          AND br.Flow_ID IS NULL
        ORDER BY af.Predicted_Probability DESC;

    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_done = 1;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        DROP TEMPORARY TABLE IF EXISTS tmp_mitigation_queue;
        RESIGNAL;
    END;

    DROP TEMPORARY TABLE IF EXISTS tmp_mitigation_queue;
    CREATE TEMPORARY TABLE tmp_mitigation_queue (
        Flow_Host VARCHAR(120),
        Attack_Category VARCHAR(60),
        Prob_Severity VARCHAR(30),
        Recommended_Rule VARCHAR(45)
    );

    OPEN cur_unmitigated;

    read_loop: LOOP
        FETCH cur_unmitigated INTO v_flow_id, v_hostname, v_attack_cat,
              v_prob, v_severity, v_gateway_id;
        IF v_done = 1 THEN
            LEAVE read_loop;
        END IF;

        IF v_severity = 'Critical' THEN
            SET v_rec_action = CONCAT('GW-', IFNULL(v_gateway_id, 0), ': DROP_IP (7200s)');
        ELSE
            SET v_rec_action = CONCAT('GW-', IFNULL(v_gateway_id, 0), ': RATE_LIMIT (3600s)');
        END IF;

        INSERT INTO tmp_mitigation_queue VALUES (
            CONCAT('#', v_flow_id, ' (', v_hostname, ')'), v_attack_cat,
            CONCAT(v_prob, ' (', v_severity, ')'), v_rec_action
        );
    END LOOP;

    CLOSE cur_unmitigated;

    SELECT * FROM tmp_mitigation_queue;
    DROP TEMPORARY TABLE IF EXISTS tmp_mitigation_queue;
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: CURSOR PROCEDURE 2
-- ============================================================================
DROP PROCEDURE IF EXISTS sp_Evaluate_Gateway_Compliance_Cursor;

DELIMITER //
CREATE PROCEDURE sp_Evaluate_Gateway_Compliance_Cursor()
BEGIN
    DECLARE v_gw_id INT;
    DECLARE v_gw_name VARCHAR(60);
    DECLARE v_tier VARCHAR(10);
    DECLARE v_latest_score DECIMAL(5,2);
    DECLARE v_rule_count INT;
    DECLARE v_posture VARCHAR(30);
    DECLARE v_done INT DEFAULT 0;

    DECLARE cur_gateways CURSOR FOR
        SELECT gw.Gateway_ID, gw.Gateway_Name, ns.Criticality_Tier
        FROM Mitigation_Gateway gw
        JOIN Network_Segment ns ON ns.Segment_ID = gw.Segment_ID
        ORDER BY gw.Gateway_ID;

    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_done = 1;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        DROP TEMPORARY TABLE IF EXISTS tmp_gw_compliance;
        RESIGNAL;
    END;

    DROP TEMPORARY TABLE IF EXISTS tmp_gw_compliance;
    CREATE TEMPORARY TABLE tmp_gw_compliance (
        Gateway_Tier VARCHAR(80),
        Latest_Score DECIMAL(5,2),
        Active_Rules INT,
        Compliance_Posture VARCHAR(30)
    );

    OPEN cur_gateways;

    gw_loop: LOOP
        FETCH cur_gateways INTO v_gw_id, v_gw_name, v_tier;
        IF v_done = 1 THEN
            LEAVE gw_loop;
        END IF;

        SET v_latest_score = NULL;
        SELECT ga.Hardening_Score
        INTO v_latest_score
        FROM Gateway_Audit ga
        WHERE ga.Gateway_ID = v_gw_id
        ORDER BY ga.Audit_Date DESC
        LIMIT 1;

        SET v_done = 0;

        SELECT COUNT(*) INTO v_rule_count
        FROM Blocking_Rule br
        WHERE br.Gateway_ID = v_gw_id;

        IF v_latest_score IS NULL THEN
            SET v_posture = 'Unaudited - Action Needed';
        ELSEIF v_tier = 'Critical' AND v_latest_score < 90.00 THEN
            SET v_posture = 'Critical Non-Compliant';
        ELSEIF v_latest_score < 80.00 THEN
            SET v_posture = 'Review Required';
        ELSE
            SET v_posture = 'Compliant';
        END IF;

        INSERT INTO tmp_gw_compliance VALUES (
            CONCAT(v_gw_name, ' (', v_tier, ')'), v_latest_score, v_rule_count, v_posture
        );
    END LOOP;

    CLOSE cur_gateways;

    SELECT * FROM tmp_gw_compliance;
    DROP TEMPORARY TABLE IF EXISTS tmp_gw_compliance;
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: STORED PROCEDURE 1 (IN + OUT)
-- ============================================================================
DROP PROCEDURE IF EXISTS sp_Deploy_Blocking_Rule;

DELIMITER //
CREATE PROCEDURE sp_Deploy_Blocking_Rule(
    IN p_Flow_ID INT,
    IN p_Gateway_ID INT,
    IN p_Action_Type VARCHAR(20),
    IN p_TTL_Seconds INT,
    OUT p_Status_Msg VARCHAR(255)
)
BEGIN
    DECLARE v_high_risk_count INT DEFAULT 0;

    DECLARE EXIT HANDLER FOR 1062
    BEGIN
        ROLLBACK;
        SET p_Status_Msg = CONCAT('ERROR (1062): Blocking rule already exists for Flow_ID ', p_Flow_ID, '.');
    END;

    DECLARE EXIT HANDLER FOR 1452
    BEGIN
        ROLLBACK;
        SET p_Status_Msg = 'ERROR (1452): Invalid Flow_ID or Gateway_ID (foreign key violation).';
    END;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    IF p_TTL_Seconds IS NULL OR p_TTL_Seconds <= 0 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Validation failed: TTL_Seconds must be greater than 0.';
    END IF;

    IF p_Action_Type NOT IN ('DROP_IP', 'QUARANTINE', 'RATE_LIMIT') THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Validation failed: Unsupported Action_Type.';
    END IF;

    SELECT COUNT(*) INTO v_high_risk_count
    FROM Attack_Forecast
    WHERE Flow_ID = p_Flow_ID
      AND Risk_Severity IN ('High', 'Critical');

    IF v_high_risk_count = 0 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Business rule violation: Flow has no High or Critical Attack_Forecast.';
    END IF;

    START TRANSACTION;

    INSERT INTO Blocking_Rule (
        Flow_ID, Rule_Seq_No, Gateway_ID, Action_Type, TTL_Seconds, Applied_Timestamp
    ) VALUES (
        p_Flow_ID, 1, p_Gateway_ID, p_Action_Type, p_TTL_Seconds, NOW()
    );

    COMMIT;
    SET p_Status_Msg = CONCAT('SUCCESS: Deployed ', p_Action_Type, ' on Gateway ', p_Gateway_ID, ' for Flow_ID ', p_Flow_ID, '.');
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: STORED PROCEDURE 2 (IN + INOUT)
-- ============================================================================
DROP PROCEDURE IF EXISTS sp_Complete_Inference_Batch;

DELIMITER //
CREATE PROCEDURE sp_Complete_Inference_Batch(
    IN p_Batch_ID INT,
    IN p_Packets_Processed BIGINT,
    INOUT p_Batch_Summary VARCHAR(255)
)
BEGIN
    DECLARE v_current_status VARCHAR(15);
    DECLARE v_flow_count INT DEFAULT 0;
    DECLARE v_high_risk_count INT DEFAULT 0;

    DECLARE EXIT HANDLER FOR NOT FOUND
    BEGIN
        ROLLBACK;
        SET p_Batch_Summary = CONCAT(p_Batch_Summary, ' | ERROR: Batch_ID ', p_Batch_ID, ' not found.');
    END;

    DECLARE EXIT HANDLER FOR 3819
    BEGIN
        ROLLBACK;
        SET p_Batch_Summary = CONCAT(p_Batch_Summary, ' | ERROR (3819): CHECK constraint violated (negative packets or invalid window time).');
    END;

    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    SELECT Batch_Status INTO v_current_status
    FROM Inference_Batch
    WHERE Batch_ID = p_Batch_ID;

    IF v_current_status IN ('Completed', 'Failed') THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'State error: Batch is already finalized (Completed or Failed).';
    END IF;

    START TRANSACTION;

    UPDATE Inference_Batch
    SET Batch_Status = 'Completed',
        Window_End = NOW(),
        Packets_Processed = p_Packets_Processed
    WHERE Batch_ID = p_Batch_ID;

    SELECT COUNT(*) INTO v_flow_count
    FROM Traffic_Flow
    WHERE Batch_ID = p_Batch_ID;

    SELECT COUNT(DISTINCT af.Flow_ID) INTO v_high_risk_count
    FROM Traffic_Flow tf
    JOIN Attack_Forecast af ON af.Flow_ID = tf.Flow_ID
    WHERE tf.Batch_ID = p_Batch_ID
      AND af.Risk_Severity IN ('High', 'Critical');

    COMMIT;

    SET p_Batch_Summary = CONCAT(
        p_Batch_Summary, ' | Batch ', p_Batch_ID, ' Completed: ',
        p_Packets_Processed, ' pkts, ', v_flow_count, ' flows, ',
        v_high_risk_count, ' high-risk flows.'
    );
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: FUNCTION 1
-- ============================================================================
DROP FUNCTION IF EXISTS fn_Calculate_Threat_Index;

DELIMITER //
CREATE FUNCTION fn_Calculate_Threat_Index(
    p_Predicted_Prob DECIMAL(5,4),
    p_Byte_Count BIGINT,
    p_Criticality_Tier VARCHAR(10)
)
RETURNS DECIMAL(6,2)
DETERMINISTIC
BEGIN
    DECLARE v_tier_mult DECIMAL(4,2);
    DECLARE v_vol_factor DECIMAL(6,4);
    DECLARE v_raw_score DECIMAL(8,4);

    IF p_Predicted_Prob IS NULL OR p_Predicted_Prob < 0 OR p_Predicted_Prob > 1.0000 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Invalid Predicted_Probability: must be between 0.0000 and 1.0000.';
    END IF;

    IF p_Byte_Count IS NULL OR p_Byte_Count <= 0 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Invalid Byte_Count: must be greater than 0.';
    END IF;

    CASE p_Criticality_Tier
        WHEN 'Critical' THEN SET v_tier_mult = 1.25;
        WHEN 'High'     THEN SET v_tier_mult = 1.10;
        WHEN 'Medium'   THEN SET v_tier_mult = 1.00;
        WHEN 'Low'      THEN SET v_tier_mult = 0.85;
        ELSE
            SIGNAL SQLSTATE '45000'
                SET MESSAGE_TEXT = 'Invalid Criticality_Tier: expected Low, Medium, High, or Critical.';
    END CASE;

    SET v_vol_factor = LEAST(1.0000, LOG10(p_Byte_Count) / 7.0);
    SET v_raw_score = ((p_Predicted_Prob * 70.0) + (v_vol_factor * 30.0)) * v_tier_mult;

    RETURN ROUND(LEAST(100.00, GREATEST(0.00, v_raw_score)), 2);
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: FUNCTION 2
-- ============================================================================
DROP FUNCTION IF EXISTS fn_Get_Analyst_Workload_Status;

DELIMITER //
CREATE FUNCTION fn_Get_Analyst_Workload_Status(p_Analyst_ID INT)
RETURNS VARCHAR(30)
READS SQL DATA
BEGIN
    DECLARE v_exists INT DEFAULT 0;
    DECLARE v_active_batches INT DEFAULT 0;
    DECLARE v_shift_count INT DEFAULT 0;

    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_exists = 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION RETURN 'Error: Evaluation Failed';

    SELECT 1 INTO v_exists
    FROM Security_Analyst
    WHERE Analyst_ID = p_Analyst_ID;

    IF v_exists = 0 THEN
        RETURN 'Analyst Not Found';
    END IF;

    SELECT COUNT(*) INTO v_active_batches
    FROM Inference_Batch
    WHERE Analyst_ID = p_Analyst_ID
      AND Batch_Status IN ('Queued', 'Running');

    SELECT COUNT(*) INTO v_shift_count
    FROM Analyst_Shift
    WHERE Analyst_ID = p_Analyst_ID;

    IF v_active_batches = 0 THEN
        RETURN 'Idle';
    ELSEIF v_active_batches >= 3 OR (v_active_batches >= 2 AND v_shift_count <= 1) THEN
        RETURN 'Overloaded';
    ELSEIF v_active_batches = 2 THEN
        RETURN 'High Load';
    ELSE
        RETURN 'Normal Load';
    END IF;
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: TRIGGER 1
-- ============================================================================
DROP TRIGGER IF EXISTS trg_Before_Insert_Attack_Forecast;

DELIMITER //
CREATE TRIGGER trg_Before_Insert_Attack_Forecast
BEFORE INSERT ON Attack_Forecast
FOR EACH ROW
BEGIN
    DECLARE v_is_active BOOLEAN DEFAULT FALSE;

    IF NEW.Predicted_Probability IS NULL
       OR NEW.Predicted_Probability < 0.0000
       OR NEW.Predicted_Probability > 1.0000 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Invalid forecast: Predicted_Probability must be between 0.0000 and 1.0000.';
    END IF;

    SELECT Is_Active INTO v_is_active
    FROM AI_Model
    WHERE Model_ID = NEW.Model_ID;

    IF v_is_active = FALSE THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Inactive AI_Model: Cannot insert Attack_Forecast from a retired model (Is_Active = FALSE).';
    END IF;

    IF NEW.Risk_Severity IS NULL OR TRIM(NEW.Risk_Severity) = '' THEN
        IF NEW.Predicted_Probability >= 0.9000 THEN
            SET NEW.Risk_Severity = 'Critical';
        ELSEIF NEW.Predicted_Probability >= 0.7000 THEN
            SET NEW.Risk_Severity = 'High';
        ELSEIF NEW.Predicted_Probability >= 0.4000 THEN
            SET NEW.Risk_Severity = 'Medium';
        ELSE
            SET NEW.Risk_Severity = 'Low';
        END IF;
    END IF;
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: TRIGGER 2
-- ============================================================================
DROP TRIGGER IF EXISTS trg_After_Update_Blocking_Rule_Audit;

DELIMITER //
CREATE TRIGGER trg_After_Update_Blocking_Rule_Audit
AFTER UPDATE ON Blocking_Rule
FOR EACH ROW
BEGIN
    IF NEW.TTL_Seconds IS NULL OR NEW.TTL_Seconds <= 0 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Audit validation error: Updated TTL_Seconds must be greater than 0.';
    END IF;

    INSERT INTO Blocking_Rule_Audit_Log (
        Flow_ID, Rule_Seq_No,
        Old_Gateway_ID, New_Gateway_ID,
        Old_Action_Type, New_Action_Type,
        Old_TTL_Seconds, New_TTL_Seconds,
        Modified_By, Modified_At
    ) VALUES (
        NEW.Flow_ID, NEW.Rule_Seq_No,
        OLD.Gateway_ID, NEW.Gateway_ID,
        OLD.Action_Type, NEW.Action_Type,
        OLD.TTL_Seconds, NEW.TTL_Seconds,
        CURRENT_USER(), NOW()
    );
END //
DELIMITER ;

-- ============================================================================
-- PHASE 4: DEMONSTRATIONS
-- Run these in order. The two deliberately invalid statements are commented
-- out so the full script completes without stopping on expected SIGNAL errors.
-- ============================================================================

-- Demo 1: Cursor 1 - high-risk flows that do not yet have blocking rules.
CALL sp_Generate_HighRisk_Mitigation_Queue();

-- Demo 2: Cursor 2 - gateway compliance posture.
CALL sp_Evaluate_Gateway_Compliance_Cursor();

-- Demo 3: Deploy a blocking rule for unmitigated high-risk Flow_ID 3.
SET @status = '';
CALL sp_Deploy_Blocking_Rule(3, 2, 'RATE_LIMIT', 3600, @status);
SELECT @status AS Deployment_Result;

-- Optional duplicate-rule exception test (expected to be handled as error 1062).
SET @status_dup = '';
CALL sp_Deploy_Blocking_Rule(1, 1, 'DROP_IP', 3600, @status_dup);
SELECT @status_dup AS Duplicate_Test;

-- Demo 4: Complete Batch 2 and return an INOUT summary.
SET @summary = 'Pipeline Run';
CALL sp_Complete_Inference_Batch(2, 915000, @summary);
SELECT @summary AS Batch_Completion_Summary;

-- Demo 5: Calculate threat indices using the stored function.
SELECT CONCAT('#', af.Flow_ID, ' ', mh.Hostname) AS Flow_Host,
       ns.Criticality_Tier,
       af.Attack_Category,
       fn_Calculate_Threat_Index(
           af.Predicted_Probability, tf.Byte_Count, ns.Criticality_Tier
       ) AS Threat_Index
FROM Attack_Forecast af
JOIN Traffic_Flow tf ON tf.Flow_ID = af.Flow_ID
JOIN Monitored_Host mh ON mh.Host_ID = tf.Host_ID
JOIN Network_Segment ns ON ns.Segment_ID = mh.Segment_ID
ORDER BY Threat_Index DESC;

-- Demo 6: Analyst workload status, including a deliberately unknown analyst ID.
SELECT Analyst_ID, Analyst_Name, Role_Level,
       fn_Get_Analyst_Workload_Status(Analyst_ID) AS Workload_Status
FROM Security_Analyst
UNION ALL
SELECT 999, 'Unknown Analyst', 'N/A',
       fn_Get_Analyst_Workload_Status(999);

-- Demo 7: Trigger 1 - Risk_Severity is automatically derived as Critical.
-- This is safe because Flow_ID 5 has no forecast yet in the Phase 3 sample data.
INSERT INTO Attack_Forecast
    (Flow_ID, Model_ID, Attack_Category, Predicted_Probability,
     Risk_Severity, Forecast_Horizon_Min, Forecast_Timestamp)
VALUES
    (5, 1, 'SSH-BruteForce-Burst', 0.9450, NULL, 10, NOW());

SELECT CONCAT('Flow ', Flow_ID, ' / Model ', Model_ID) AS Flow_Model,
       Attack_Category, Predicted_Probability, Risk_Severity
FROM Attack_Forecast
WHERE Flow_ID = 5;

-- Expected failure test for Trigger 1 (retired model): uncomment to test.
-- INSERT INTO Attack_Forecast
--     (Flow_ID, Model_ID, Attack_Category, Predicted_Probability,
--      Risk_Severity, Forecast_Horizon_Min, Forecast_Timestamp)
-- VALUES (4, 3, 'DNS-Tunneling', 0.7800, 'High', 15, NOW());

-- Demo 8: Trigger 2 - update Flow_ID 5's existing blocking rule and inspect audit log.
UPDATE Blocking_Rule
SET Action_Type = 'DROP_IP', TTL_Seconds = 14400
WHERE Flow_ID = 5 AND Rule_Seq_No = 1;

SELECT CONCAT('#', Audit_Log_ID, ' (Flow ', Flow_ID, ')') AS Log_Flow,
       CONCAT(Old_Action_Type, ' -> ', New_Action_Type) AS Action_Change,
       CONCAT(Old_TTL_Seconds, ' -> ', New_TTL_Seconds) AS TTL_Change,
       Modified_By
FROM Blocking_Rule_Audit_Log;

-- Expected failure test for Trigger 2 (invalid TTL): uncomment to test.
-- UPDATE Blocking_Rule
-- SET TTL_Seconds = -100
-- WHERE Flow_ID = 5 AND Rule_Seq_No = 1;

-- Final verification: all 13 Phase 3 tables and the Phase 4 audit table.
SHOW TABLES;

SELECT 'Network_Segment' AS Table_Name, COUNT(*) AS Row_Count FROM Network_Segment
UNION ALL SELECT 'Monitored_Host', COUNT(*) FROM Monitored_Host
UNION ALL SELECT 'Capture_Sensor', COUNT(*) FROM Capture_Sensor
UNION ALL SELECT 'Security_Analyst', COUNT(*) FROM Security_Analyst
UNION ALL SELECT 'Analyst_Shift', COUNT(*) FROM Analyst_Shift
UNION ALL SELECT 'AI_Model', COUNT(*) FROM AI_Model
UNION ALL SELECT 'Inference_Batch', COUNT(*) FROM Inference_Batch
UNION ALL SELECT 'Traffic_Flow', COUNT(*) FROM Traffic_Flow
UNION ALL SELECT 'Attack_Forecast', COUNT(*) FROM Attack_Forecast
UNION ALL SELECT 'Mitigation_Gateway', COUNT(*) FROM Mitigation_Gateway
UNION ALL SELECT 'Blocking_Rule', COUNT(*) FROM Blocking_Rule
UNION ALL SELECT 'Threat_Auditor', COUNT(*) FROM Threat_Auditor
UNION ALL SELECT 'Gateway_Audit', COUNT(*) FROM Gateway_Audit;
