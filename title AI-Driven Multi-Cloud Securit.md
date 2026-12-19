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

