"""Brief chart descriptions and optional interpretation."""
import streamlit as st
WHY={
'monthly':'Use recent complete months to estimate how many new records need review. A low partial month may simply have fewer days.',
'cum':'Compare years at the same month to see whether the review workload is growing. If the filter starts midyear, the line begins there.',
'aligned':'Matching calendar periods remove the advantage of a longer year. Check both the count and the percentage when the prior year was small.',
'urgent':'A surge in high and critical CVSS ratings may increase triage work. Check KEV and product matches before assigning priority.',
'additions':'An older CVE can require attention today. Review recent additions against software still deployed in your environment.',
'annual':'Use long-term volume to plan capacity. Check whether the first and last years cover all twelve months.',
'sev_count':'Counts help estimate review volume by CVSS severity. A growing unscored group may need a separate review queue.',
'sev_share':'Shares reveal a change in the mix even when total publication volume changes. Read this alongside the counts.',
'coverage_pct':'A falling percentage means more records lack a usable score. A CVSS-only filter will miss those records.',
'critical_pct_of_scored':'Use this to separate growth in Critical ratings from growth in publications. Low scoring coverage can skew the percentage.',
'vshare':'A shift in the preferred version can change apparent CVSS severity trends even when the underlying products are similar.',
'avail':'Check how much evidence a version-specific rule would cover. A CVE with several versions contributes to more than one series.',
'means':'Look for changes in scoring patterns within a version. Different versions and small groups can make averages misleading.',
'vmix':'Compare how often each version assigns a given CVSS severity. The groups can contain different CVEs and v2 has no Critical band.',
'delta':'Values near zero show close agreement. Look at the tails to find assessments that could lead to different triage decisions.',
'pairs':'Points far from the diagonal deserve a vector review. Above the line the second assessment is higher. A reported zero is a score.',
'kev_month':'Review busy listing months for concentrations of affected vendors or products. Listing dates can lag publication.',
'kev_year':'Compare catalog growth across full years and keep in mind that CISA can add old vulnerabilities.',
'kevshare':'Older publications have had more time to enter KEV. A low share for recent CVEs does not establish lower risk.',
'delay':'Long delays can expose maintenance gaps for older supported software. The listing date cannot establish when exploitation began.',
'cna':'A large assigning organization can drive publication totals. Check affected product data before attributing records to a vendor.',
'cnatrend':'A jump from one assigning organization can explain a wider spike. Check for a batch of publications before concluding risk rose.',
'epss_dist':'Use the upper ranges to estimate how many CVEs need closer review at a chosen threshold. A high probability is a forecast.',
'epss_mean':'A few high scores can pull the average up. Compare the median to see whether the shift is widespread.',
'epss_median':'This gives a baseline for a typical scored CVE. A stable median can hide large changes near the top of the distribution.',
'epss_p90':'A rising upper tail suggests more attention may be needed for higher probability records even if the median barely moves.',
'epss_expected':'Summing individual probabilities estimates how many scored CVEs might see exploitation activity in a 30-day window. Consecutive forecasts overlap.',
'epss_above_threshold':'Use the count to size a review queue. Check the share and coverage before attributing a rise to changed probabilities.',
'epss_scored':'Changes in feed size can move the threshold count even if individual CVEs keep the same scores.',
'epss_coverage_pct':'Low coverage leaves blind spots in the selected population. Missing observations cannot be treated as zero probability.',
'age':'A long delay highlights older software worth revisiting. Negative intervals are shown separately because the two publication systems can differ.',
'listed':'Look for lower CVSS scores in KEV that a severity cutoff could miss. Current ratings may differ from those at listing.',
'paired':'Comparing the same CVEs avoids replacing one population with another. The four dates show association and cannot establish that listing caused a change.',
'window':'Look for movement that began before listing or persisted afterward. Requiring complete windows excludes recent listings and records with gaps.',
'offset':'Check whether this CVE crossed your threshold before listing and whether the increase lasted. A missing dot means no observation.',
'moves':'Large changes can draw attention to older CVEs. Compare both probabilities because a large jump can still end below your threshold.',
'cross':'A low CVSS score can coexist with a relatively high EPSS estimate. Use both when reviewing priority and check the number of contributing CVEs.',
'individual':'Use the latest score and direction of travel together. Model changes and gaps limit comparisons, especially across sparse historical data.'
}

def note(key,description):
    st.caption('• '+description)
    with st.expander('Why This Matters'):
        st.write(WHY[key])
