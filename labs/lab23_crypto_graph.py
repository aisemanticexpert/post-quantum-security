"""Lab 23 - The inventory as a knowledge graph: what breaks if we change this?   Needs: pip install rdflib
      python labs/lab23_crypto_graph.py
"""
from rdflib import Graph

DATA = """
@prefix c: <https://example.org/crypto#> .
@prefix w: <https://wrenfield.example/id/> .

w:claims-api   a c:Service ; c:owner "Claims" ;      c:uses w:key-tokens, w:key-docs ; c:dependsOn w:identity .
w:portal       a c:Service ; c:owner "Platform" ;    c:uses w:cert-www ;              c:dependsOn w:claims-api .
w:gateway      a c:Service ; c:owner "Integration" ; c:uses w:cert-partners ;         c:dependsOn w:claims-api .
w:identity     a c:Service ; c:owner "Security" ;    c:uses w:key-id .
w:payments     a c:Service ; c:owner "Payments" ;    c:uses w:key-pay ;               c:dependsOn w:identity .
w:archive      a c:Service ; c:owner "Records" ;     c:uses w:key-archive .

w:key-docs     a c:Key ; c:algorithm c:RSA-3072 ; c:job c:KeyTransport ; c:protects w:medical ; c:storedIn w:hsm-old .
w:key-archive  a c:Key ; c:algorithm c:RSA-4096 ; c:job c:KeyTransport ; c:protects w:policies ; c:storedIn w:hsm-old .
w:key-tokens   a c:Key ; c:algorithm c:RSA-2048 ; c:job c:Signature ; c:storedIn w:cloud-kms .
w:key-id       a c:Key ; c:algorithm c:P-256 ;    c:job c:Signature ; c:storedIn w:cloud-kms .
w:key-pay      a c:Key ; c:algorithm c:P-256 ;    c:job c:Signature ; c:storedIn w:hsm-old .
w:cert-www     a c:Certificate ; c:algorithm c:P-256 ;    c:job c:Signature ; c:issuedBy w:public-ca .
w:cert-partners a c:Certificate ; c:algorithm c:RSA-2048 ; c:job c:Signature ; c:issuedBy w:partner-ca .

w:medical      a c:DataClass ; c:secretForYears 30 .
w:policies     a c:DataClass ; c:secretForYears 60 .
w:hsm-old      a c:Module ; c:supports c:RSA-3072, c:RSA-4096, c:P-256 .
w:cloud-kms    a c:Module ; c:supports c:RSA-2048, c:P-256, c:ML-DSA-65, c:ML-KEM-768 .

c:RSA-2048 a c:QuantumVulnerable . c:RSA-3072 a c:QuantumVulnerable .
c:RSA-4096 a c:QuantumVulnerable . c:P-256 a c:QuantumVulnerable .
c:Signature c:replacedBy c:ML-DSA-65 . c:KeyTransport c:replacedBy c:ML-KEM-768 .
"""

QUESTIONS = [
    ("Which vulnerable keys protect data that must stay secret past ten years?", """
        SELECT ?key ?years ?owner WHERE {
          ?key c:algorithm/a c:QuantumVulnerable ; c:protects/c:secretForYears ?years .
          ?s c:uses ?key ; c:owner ?owner . FILTER(?years > 10) } ORDER BY DESC(?years)"""),
    ("If the sign-in service changes its token signature, who must be told?", """
        SELECT DISTINCT ?service ?owner WHERE { ?service c:dependsOn+ w:identity ; c:owner ?owner } ORDER BY ?service"""),
    ("Which keys cannot move, because their module does not know the replacement?", """
        SELECT ?key ?new ?module WHERE {
          ?key c:job/c:replacedBy ?new ; c:storedIn ?module .
          FILTER NOT EXISTS { ?module c:supports ?new } } ORDER BY ?key"""),
    ("Which keys have no recorded place where they are stored?", """
        SELECT ?key WHERE { ?key c:algorithm ?a . FILTER NOT EXISTS { ?key c:storedIn ?m } } ORDER BY ?key"""),
]

if __name__ == "__main__":
    g = Graph().parse(data=DATA, format="turtle")
    print("%d facts" % len(g))
    for question, query in QUESTIONS:
        print("\n" + question)
        for row in g.query(query): print("   " + "  ".join(str(v).split("/")[-1].split("#")[-1] for v in row))
