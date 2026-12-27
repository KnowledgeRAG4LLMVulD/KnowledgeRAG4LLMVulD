# LLMs Struggle to Differentiate Vulnerable Code from Patched Code: An Empirical Study and Knowledge-level Enhancement Framework

We propose a novel LLM-based vulnerability detection technique Vul-RAG, which leverages knowledge-level retrieval-augmented generation (RAG) framework to detect vulnerability for the given code. To evaluate our approach, we construct a new benchmark LinuxVul that exclusively contains pairs of vulnerable and similar-but-correct code.

## Benchmark

Based on Linux Kernel CVEs, we curated a challenging benchmark enriched with more vulnerability information. The [full dataset](./dataset/Linux_kernel_clean_data.json) encompasses 4667 vulnerable and patched code function pairs across 2174 CVEs. We focused on the top-10 CWEs within this dataset (*i.e., [Linux_kernel_clean_data_top10_CWEs.json](./dataset/Linux_kernel_clean_data_top10_CWEs.json)*) to conduct our experientments. The divided data for each CWE is placed in the directory [./benchmark](./benchmark/). The specific data fields in our benchmark contain the following information for each vulnerability:

* **CVE ID:** The unique identifier assigned to a reported vulnerability in the Common Vulnerabilities and Exposures (CVE).
* **CVE Description:** A detailed description of the vulnerability provided by the CVE system, including the manifestation of the vulnerability, potential impact, and the environment in which the vulnerability may occur.
* **CWE ID:** The Common Weakness Enumeration identifier that categorizes the type of vulnerability exploits.
* **Vulnerable Code:** The source code snippet containing the vulnerability that requires patching, which will be modified in the commit.
* **Patched Code:** The source code snippet that has been committed to fix the vulnerability in the vulnerable code.
* **Patch Diff:** A detailed line-level difference between the vulnerable and patched code, consisting of added and deleted lines.

We divided the vulnerable and patched code pairs from the top-10 CWE categories into a training set and a test set—the training set was utilized to construct the vulnerability knowledge base, while the test set was for experimental evaluation. Our training set comprised 1154 CVEs with 2317 pairs of vulnerable and patched code snippets, while the test set included 420 CVEs with 586 pairs. The statistical data for each CWE category is detailed below.

| CWE      | Training Set CVE Num. | Training Set Func. Pair Num. | Test Set CVE Num. | Test Set Func. Pair Num. |
|----------|----------------------|------------------------------|-------------------|--------------------------|
| CWE-416  | 300                  | 660                          | 117               | 166                      |
| CWE-476  | 163                  | 281                          | 58                | 71                       |
| CWE-362  | 159                  | 320                          | 53                | 81                       |
| CWE-119  | 111                  | 173                          | 36                | 44                       |
| CWE-787  | 107                  | 187                          | 40                | 47                       |
| CWE-20   | 79                   | 182                          | 36                | 46                       |
| CWE-200  | 92                   | 152                          | 31                | 39                       |
| CWE-125  | 89                   | 140                          | 29                | 35                       |
| CWE-264  | 41                   | 120                          | 13                | 31                       |
| CWE-401  | 76                   | 101                          | 23                | 26                       |


## Vulnerability Knowledge

We leveraged GPT-4o-mini to extract high-level vulnerability knowledge from the top-10 CVEs in our benchmark's training set. The extracted knowledge for each CWE is stored in [./vulnerability knowledge](./vulnerability%20knowledge/).

