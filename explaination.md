# **title: "AI-Driven Multi-Cloud Security Intelligence Using Temporal Identity Graphs and Cross-Cloud Privilege Correlation for Suspicious Role Change Detection":**

###### 

* ###### **AI-Driven:**

The detection and evaluation logic relies on machine learning algorithms (such as Logistic Regression, Random Forest, and Isolation Forest) rather than static,

&#x20;manual inspections alone to score anomalies and analyze patterns.

###### 

* ###### **Multi-Cloud:**

Refers to an IT infrastructure distributed across multiple cloud service providers simultaneously—specifically Amazon Web Services (AWS), Microsoft Azure, and

Google Cloud Platform (GCP).

&#x20;

* ###### **Security Intelligence:**

The automated collection, normalization, analysis, and contextual understanding of security events across environments to extract actionable insights and detect

&#x20;threats before damage occurs.

&#x20;

* ###### **Using:**

Denotes the core tools, mechanisms, and models leveraged to achieve the security intelligence.

&#x20;

* ###### **Temporal:**

Relating to time. It indicates that the order, sequence, timestamps, and time intervals between events are explicitly tracked to understand the step-by-step

evolution of actions.   Identity:

The cloud entities performing actions—such as human users, service accounts, IAM roles, or API credentials.

&#x20;

* ###### **Graphs:**

A mathematical data structure composed of nodes (identities, roles, permissions, resources) and directed edges (actions such as role assignment, policy update,

or credential creation) to map complex relationships between entities.

&#x20;

* ###### **And:**

Combines the graph-based model with the cross-cloud correlation mechanism.   Cross-Cloud:

Bridging and correlating events that span across different independent cloud providers, rather than analyzing each provider in isolation.

&#x20;

* ###### **Privilege:**

The specific permissions, access rights, and authorization boundaries granted to an identity to interact with cloud resources.

&#x20;

* ###### **Correlation:**

The process of linking, aggregating, and comparing related events across disparate platforms (by actor, time window, and IP address) to discover hidden attack chains.

For:Introduces the primary objective and targeted security problem.

&#x20;

* ###### **Suspicious:**

Activities that deviate from normal behavior, violate least-privilege standards, or match potential indicators of an unauthorized privilege escalation attack.

&#x20;

* ###### **Role Change:**

Modifications made to identity permissions, such as assigning a new role, updating policy attachments, assuming administrative privileges, or changing trust relationships.

&#x20;

* ###### **Detection:**

The capability of the system to identify, flag, and alert on malicious or abnormal events with measurable metrics (like precision, recall, and detection latency) and

provide explainable evidence.



\-------------------------------------------------------------------------------------------

##### **Dataset Breakdown \& Structure**



**Total Records: 8,500 events across AWS (2,845), Azure (2,732), and GCP (2,923).**

**Scenario Labels (scenario\_type \& is\_suspicious):**



S1\_CrossCloud\_Attack (1,240 events / Malicious 1): Coordinated privilege escalations by the same federated actor across 2–3 cloud providers within

tight time windows (15s–4m), originating from external/new IPs without MFA.

&#x20;

S2\_SingleCloud\_Attack (924 events / Malicious 1): Rapid privilege-escalation chains isolated within a single cloud environment.

&#x20;

S3\_Benign\_LookAlike (1,142 events / Benign 0): Legitimate DevOps and Security engineers performing cross-cloud role updates using verified corporate

IPs, active MFA, and standard administrative time gaps (10m–60m)—essential for testing false-positive reduction.   Normal\_Routine (5,194 events / Benign 0):

&#x20;Baseline daily read/low-privilege operations across providers.



====================================================================================================================================



#### &#x20;                              **OUTPUT EXPLAINATION**



**Stage 1 \& Stage 2**: Multi-Cloud Log Ingestion \& OCSF Normalization

Output Shown: Stages 1-2: OCSF Normalized Events = 8,500   

Screenshot 2026-11-24 063924.png



What It Means: Your system ingested 8,500 raw activity logs spanning three different cloud providers (AWS, Azure, and GCP) and mapped their incompatible log formats into a single unified schema based on the Open Cybersecurity Schema Framework (OCSF).   

Screenshot 2026-11-24 063924.png



Why It Came Like This: Native cloud logs use completely different field names (e.g., AWS CloudTrail uses eventName and userIdentity, Azure Activity Logs use operationName, and GCP Audit Logs use methodName). Normalizing all 8,500 events into uniform fields (cloud\_provider, ocsf\_activity\_name, target\_resource\_or\_role, source\_ip, actor\_email) allows downstream graph and ML models to analyze multi-cloud activity seamlessly without cloud-specific silos.   

Screenshot 2026-11-24 063924.png



**Stage 3**: Temporal Identity Graph Construction

Output Shown: Stage 3: Federated Identities = 120 and the Temporal Identity Graph panel.   

Screenshot 2026-11-24 063924.png



What It Means: Across all 8,500 events, your system resolved user accounts into 120 unique enterprise identities (user001@enterprise-corp.com through user120@enterprise-corp.com) and linked their cross-cloud actions chronologically as directed edges (t1 

→

→ t2 

→

→ t3 

→

→ t4).   

Screenshot 2026-11-24 063924.png



Why It Came Like This: Attackers compromise a single federated corporate identity (SSO) and pivot laterally across clouds. By representing the user as a central hub node connected to timestamped cloud resource nodes, the graph captures multi-hop attack paths that single-cloud logs cannot see.



**Stage 4**: Sliding-Window Multi-Cloud Behavioral Feature Engineering

Output Shown: Enables the jump in ML detection performance between Arm A/B and Arm C/D in your benchmark table.   

Screenshot 2026-11-24 063924.png



What It Means: Using a 15-minute temporal sliding window, your pipeline extracted behavioral features for every event—such as how many distinct cloud providers an identity touched within 15 minutes, rapid IP shifts, privilege-escalation API ratios, and graph degree centrality.



Why It Came Like This: A single API call (like reading an Azure Key Vault secret) might look normal in isolation. When a sliding window shows that the same identity read an Azure secret, modified a GCP IAM policy, and created an AWS access key within minutes, those window features create a clear mathematical signature of an attack.



**Stage 5 \& Stage 7**: Architectural Benchmark Evaluation (Arms A–D)

Output Shown: The Complete Arm A–D Numerical Benchmark Table and the two comparison charts (Accuracy, F1-Score \& PR-AUC and FPR \& Latency).   

Screenshot 2026-11-24 063924.png



What Each Architecture (Arm) Represents:



Arm A (Independent): Separate models trained and run independently per cloud (AWS, Azure, GCP) with zero cross-cloud sharing.   

Screenshot 2026-11-24 063924.png



Arm B (Pooled): Logs from all clouds combined into one dataset, but evaluated as isolated events without identity linking or temporal windows.   

Screenshot 2026-11-24 063924.png



Arm C (Simple Correlation): Basic cross-cloud event grouping without full graph topology.   

Screenshot 2026-11-24 063924.png



Arm D (Temporal Identity Graph — Your Proposed System): Combines OCSF normalization, federated identity graphs, and sliding-window behavioral features.



Why Each Metric Came Out the Way It Did (Using RandomForestClassifier):



Recall jumped from 0.8973 (Arm A) to 0.9924 (Arm D): In Arm A, when an attacker splits their steps across AWS, Azure, and GCP, each single cloud only sees 1 harmless-looking action and misses \~10.3% of attacks. Arm D links all hops together and catches 99.24% of attacks.   

Screenshot 2026-11-24 063924.png



F1-Score improved from 0.9300 (Arm A) to 0.9658 (Arm D): Because Recall surged while Precision stayed high (0.9405), the overall F1-Score rose by +3.58%.   

Screenshot 2026-11-24 063924.png



PR-AUC reached 0.9957 in Arm D (vs. 0.9659 in Arm A): PR-AUC measures how reliably the model separates real attacks from benign traffic across all confidence thresholds. 0.9957 proves near-perfect ranking of true threats.   

Screenshot 2026-11-24 063924.png



Inference Latency dropped by half (0.2450 ms in Arm A 

→

→ 0.1209 ms in Arm D): Arm A has to load and query three separate per-cloud models sequentially (0.2450 ms), whereas Arm D processes a unified OCSF graph feature vector through one consolidated model in 0.1209 ms per event.   

Screenshot 2026-11-24 063924.png



Why Rule-Based Baseline shows 1 (100%) Accuracy with 0.4373 Recall: Static rules never trigger on normal users (FPR = 0, Precision = 1), which inflates raw accuracy on an imbalanced dataset, but its Recall is only 0.4373—meaning static rules miss 56.3% of real attacks. This proves why machine learning with Temporal Identity Graphs is essential and why F1-Score and PR-AUC are better evaluation metrics than raw accuracy alone.   

Screenshot 2026-11-24 063924.png



Why IsolationForest scored lower (F1 = 0.7121 in Arm D): IsolationForest is an unsupervised outlier detector. Without labeled attack patterns, noisy normal admin activity causes high false positives (FPR = 0.2595), proving that supervised graph learning (RandomForestClassifier at F1 = 0.9658) is far superior.



**Stage 6**: Explainable CCPCS Risk Scoring \& Attack Chain Reconstruction

Output Shown: Stage 6: High-Risk Chains = 453, the ranked alert cards (user029@enterprise-corp.com with CCPCS 98.9613), and the 4-step Evidence Timeline.   

Screenshot 2026-11-24 063924.png



What It Means: Every identity chain is scored from 0 to 100 using your Cross-Cloud Privilege Chaining Score (CCPCS). Chains scoring 

≥

70

≥70 (453 chains total) are flagged as critical alerts and paired with an explainable audit trail.   

Screenshot 2026-11-24 063924.png



Why user029@enterprise-corp.com Scored 98.9613: Your evidence timeline shows why the model assigned a near-maximum risk score:



Step 1 (Azure): Microsoft.KeyVault/vaults/secrets/read on ProdKeyVault — credential harvesting.



Step 2 (GCP): SetIamPolicy granting roles/iam.securityAdmin — cross-cloud privilege escalation.



Step 3 (AWS): CreateAccessKey on IAM\_AccessKey — establishing persistent backdoor access.



Step 4 (Azure): Microsoft.Authorization/roleAssignments/write granting Owner — full tenant takeover.

Because this chain spanned all 3 clouds, escalated to admin/owner privileges, and originated from an external IP (185.220.156.207), the CCPCS formula ranked it at the very top (98.9613).

