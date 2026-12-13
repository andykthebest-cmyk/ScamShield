// ScamShield rule engine (C++17).
// stdin (tab separated):
//   R <category> <title> <weight> <phrase>
//   A <category> <advice>
//   U <link> <flag,flag>
//   T <message>
// stdout: SCORE, LEVEL, REASON (severity, title, detail, marks) and ADVICE lines.
#include <algorithm>
#include <cctype>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
using namespace std;

struct Rule { string cat, title; int w; string phrase; };
struct Reason { int rank; string sev, title, detail, marks; };

static vector<string> split(const string& s, char d) {
    vector<string> out;
    string cur;
    stringstream ss(s);
    while (getline(ss, cur, d)) out.push_back(cur);
    return out;
}

// Lowercase letters/digits, everything else becomes a single space.
static string norm(const string& s) {
    string o;
    bool sp = true;
    for (unsigned char c : s) {
        if (isalnum(c)) { o += (char)tolower(c); sp = false; }
        else if (!sp) { o += ' '; sp = true; }
    }
    while (!o.empty() && o.back() == ' ') o.pop_back();
    return o;
}

static int rankOf(const string& s) { return s == "high" ? 0 : s == "moderate" ? 1 : 2; }

static pair<int, string> flagInfo(const string& fl) {
    auto p = fl.find(':');
    string k = fl.substr(0, p), arg = (p == string::npos) ? "" : fl.substr(p + 1);
    if (k == "ip_host") return {25, "uses a raw IP address instead of a website name"};
    if (k == "at_sign") return {20, "hides the real website behind an @ sign"};
    if (k == "punycode") return {25, "uses look-alike foreign characters in the web address"};
    if (k == "shortener") return {15, "is a shortened link, so you cannot see where it goes"};
    if (k == "odd_tld") return {15, "ends in a cheap address often used by scammers"};
    if (k == "many_hyphens") return {10, "has many hyphens, common in fake sites"};
    if (k == "http_only") return {10, "is not secure (http, not https)"};
    if (k == "long_domain") return {8, "has an unusually long web address"};
    if (k == "fake_brand") return {35, "pretends to be " + arg + " but is not its official site"};
    if (k == "lookalike") return {35, "looks like a misspelt copy of " + arg};
    return {0, ""};
}

int main() {
    vector<Rule> rules;
    map<string, string> advice;
    vector<pair<string, string>> urls;
    string text, line;

    try {
        while (getline(cin, line)) {
            if (line.size() < 2) continue;
            auto f = split(line, '\t');
            if (f[0] == "R" && f.size() >= 5) rules.push_back({f[1], f[2], stoi(f[3]), f[4]});
            else if (f[0] == "A" && f.size() >= 3) advice[f[1]] = f[2];
            else if (f[0] == "U" && f.size() >= 3) urls.push_back({f[1], f[2]});
            else if (f[0] == "T") text = line.substr(2);
        }
    } catch (...) {
        cout << "ERROR\tbad input\n";
        return 1;
    }

    const string hay = " " + norm(text) + " ";
    map<string, vector<pair<int, string>>> hits;
    map<string, string> titles;
    for (auto& r : rules) {
        string p = norm(r.phrase);
        if (p.empty()) continue;
        if (hay.find(" " + p + " ") != string::npos) {
            hits[r.cat].push_back({r.w, p});
            titles[r.cat] = r.title;
        }
    }

    int score = 0;
    vector<Reason> reasons;
    vector<string> tips;
    set<string> seenTips;

    for (auto& [cat, v] : hits) {
        sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.first > b.first; });
        int base = v[0].first;
        score += base + min(10, 5 * (int)(v.size() - 1));
        string sev = base >= 30 ? "high" : base >= 15 ? "moderate" : "info";
        string detail = "Found:", marks;
        for (size_t i = 0; i < v.size(); i++) {
            detail += (i ? ", \"" : " \"") + v[i].second + "\"";
            marks += (i ? "|" : "") + v[i].second;
        }
        reasons.push_back({rankOf(sev), sev, titles[cat], detail, marks});
        if (advice.count(cat) && seenTips.insert(advice[cat]).second) tips.push_back(advice[cat]);
    }

    int urlScore = 0, flagged = 0;
    for (auto& [url, flags] : urls) {
        if (flags == "-") continue;
        int sum = 0;
        string desc;
        for (auto& fl : split(flags, ',')) {
            auto info = flagInfo(fl);
            if (info.first == 0) continue;
            sum += info.first;
            desc += (desc.empty() ? "" : "; ") + info.second;
        }
        if (sum == 0) continue;
        flagged++;
        urlScore = max(urlScore, min(60, sum));
        string sev = sum >= 30 ? "high" : "moderate";
        reasons.push_back({rankOf(sev), sev, "Suspicious link", "This link " + desc + ".", url});
    }
    if (flagged > 1) urlScore = min(60, urlScore + 5 * (flagged - 1));
    score += urlScore;
    if (urlScore > 0 && seenTips.insert("Do not open links in unexpected messages. Type the official website yourself.").second)
        tips.push_back("Do not open links in unexpected messages. Type the official website yourself.");

    if (hits.count("urgency") && hits.size() >= 2) {
        score += 15;
        reasons.push_back({1, "moderate", "Pressure plus a request",
                           "Rushing you while asking for something is the classic scam pattern.", "-"});
    }
    if (urlScore > 0 && !hits.empty()) {
        score += 10;
        reasons.push_back({1, "moderate", "Link plus a request",
                           "A suspicious link combined with scam wording is a strong warning sign.", "-"});
    }

    score = min(score, 100);
    string level = score >= 60 ? "high" : score >= 30 ? "moderate" : "low";
    stable_sort(reasons.begin(), reasons.end(), [](const Reason& a, const Reason& b) { return a.rank < b.rank; });

    cout << "SCORE\t" << score << "\n";
    cout << "LEVEL\t" << level << "\n";
    for (auto& r : reasons)
        cout << "REASON\t" << r.sev << "\t" << r.title << "\t" << r.detail << "\t" << (r.marks.empty() ? "-" : r.marks) << "\n";
    for (auto& t : tips) cout << "ADVICE\t" << t << "\n";
    return 0;
}