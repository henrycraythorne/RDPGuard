using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

partial class Guard {
    const string KeyFile="GitHub.dpapi";
    const string Endpoint="https://api.github.com/repos/henrycraythorne/RDPGuard/contents/shared.txt";
    const string Header="# RDPGuard public blocklist. One public IP address per line.\n";
    // Conservative exclusions for private, documentation, transition and special-use space.
    static bool PublicIP(string ip) {
        string canonical=Address(ip);
        if(canonical==null) return false;
        byte[] b=IPAddress.Parse(canonical).GetAddressBytes();
        if(b.Length==4) {
            int a=b[0],c=b[1],d=b[2];
            return !(a==10 || a==127 || (a==100 && c>=64 && c<=127) ||
                (a==169 && c==254) || (a==172 && c>=16 && c<=31) ||
                (a==192 && (c==168 || (c==0 && (d==0 || d==2)) ||
                 (c==88 && d==99) || (c==31 && d==196) || (c==52 && d==193) || (c==175 && d==48))) ||
                (a==198 && (c==18 || c==19 || (c==51 && d==100))) || (a==203 && c==0 && d==113));
        }
        if((b[0]&224)!=32) return false;
        if(b[0]==32 && (b[1]==2 || (b[1]==1 && (b[2]<=1 || (b[2]==13 && b[3]==184))))) return false;
        if(b[0]==63 && (b[1]&240)==240) return false;
        if(b[0]==38 && b[1]==32 && b[2]==0 && b[3]==79 && b[4]==128 && b[5]==0) return false;
        return true;
    }
    static HashSet<string> Eligible(IEnumerable<string> entries,IEnumerable<string> trusted) {
        return new HashSet<string>(entries.Where(PublicIP).Except(trusted));
    }
    static string Request(string token,string body) {
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var req=(HttpWebRequest)WebRequest.Create(Endpoint+(body==null?"?ref=blocklist&check="+Guid.NewGuid().ToString("N"):""));
        req.CachePolicy=new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
        req.Headers[HttpRequestHeader.CacheControl]="no-cache, no-store";
        req.UserAgent="RDPGuard-SharedList"; req.Accept="application/vnd.github+json";
        req.AllowAutoRedirect=false; req.Timeout=20000; req.ReadWriteTimeout=20000;
        if(token!=null) req.Headers[HttpRequestHeader.Authorization]="Bearer "+token;
        if(body!=null) {
            req.Method="PUT"; req.ContentType="application/json";
            byte[] buffer=Encoding.UTF8.GetBytes(body);
            req.ContentLength=buffer.Length;
            using(var stream=req.GetRequestStream()) stream.Write(buffer,0,buffer.Length);
        }
        using(var res=(HttpWebResponse)req.GetResponse())
        using(var input=new StreamReader(res.GetResponseStream())) {
            if(res.StatusCode!=HttpStatusCode.OK && res.StatusCode!=HttpStatusCode.Created)
                throw new IOException("Unexpected GitHub response.");
            if(body!=null) return "";
            var chars=new char[2000000];
            int n=input.ReadBlock(chars,0,chars.Length);
            if(n==chars.Length) throw new IOException("GitHub response exceeds limit.");
            return new string(chars,0,n);
        }
    }
    static HashSet<string> DecodeList(string json,out string sha) {
        var data=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(json);
        sha=(string)data["sha"];
        if(String.IsNullOrEmpty(sha) || (string)data["encoding"]!="base64") throw new IOException("Unsupported shared list.");
        var bytes=Convert.FromBase64String((string)data["content"]);
        var ips=Parse(new UTF8Encoding(false,true).GetString(bytes));
        if(ips.Any(x=>!PublicIP(x))) throw new IOException("Shared list contains non-public addresses. Import cancelled.");
        return ips;
    }
    static string Merge(string json,HashSet<string> local) {
        string sha;
        var shared=DecodeList(json,out sha);
        if(local.IsSubsetOf(shared)) return null;
        shared.UnionWith(local);
        byte[] bytes=Encoding.UTF8.GetBytes(Header+String.Join("\n",shared.OrderBy(x=>x,StringComparer.Ordinal))+"\n");
        if(bytes.Length>1000000) throw new IOException("Shared list reached the 1 MB upload limit.");
        return new JavaScriptSerializer().Serialize(new {message="Merge RDPGuard public blocklist",branch="blocklist",
            sha=sha,content=Convert.ToBase64String(bytes)});
    }
    // A public address seen on the local blocklist and now absent was unblocked.
    // Only the importer consults this ledger. New local attacks can still qualify.
    const string Ledger="BlockHistory.txt", Legacy="Import.legacy";
    static HashSet<string> Known() {
        return File.Exists(Ledger)?Parse(File.ReadAllText(Ledger)):new HashSet<string>();
    }
    // Callers hold ListLock. Atomic replacement also protects against interrupted upgrades.
    static void Remember(IEnumerable<string> addresses) {
        var known=Known();
        int count=known.Count;
        known.UnionWith(addresses.Where(PublicIP));
        if(known.Count==count && File.Exists(Ledger)) return;
        File.WriteAllLines(Ledger+".tmp",known.OrderBy(ip=>ip,StringComparer.Ordinal));
        if(File.Exists(Ledger)) File.Replace(Ledger+".tmp",Ledger,null);
        else File.Move(Ledger+".tmp",Ledger);
    }
    static void PrepareLegacyImport() {
        using(ListLock()) {
            if(File.Exists(Legacy) || File.Exists(Ledger)) return;
            DateTime cutoff=DateTime.MinValue;
            var prior=new HashSet<string>();
            foreach(string file in new[]{"Guard.old.log","Guard.log"}) {
                if(!File.Exists(file)) continue;
                foreach(string line in File.ReadLines(file)) {
                    int space=line.IndexOf(' ');
                    if(space<=0) continue;
                    string detail=line.Substring(space+1);
                    if(detail.StartsWith("Added ",StringComparison.Ordinal)) {
                        string ip=Address(detail.Split(' ')[1]);
                        if(ip!=null) prior.Add(ip);
                    }
                    DateTime stamp;
                    if(detail.StartsWith("Shared list imported.",StringComparison.Ordinal) &&
                        DateTime.TryParseExact(line.Substring(0,space),"o",System.Globalization.CultureInfo.InvariantCulture,
                            System.Globalization.DateTimeStyles.RoundtripKind,out stamp) && stamp>cutoff) cutoff=stamp;
                }
            }
            // Never guess that an absent legacy block is safe to restore.
            string boundary=cutoff==DateTime.MinValue ? "baseline" :
                cutoff.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ",System.Globalization.CultureInfo.InvariantCulture);
            File.WriteAllText(Legacy,boundary);
            Remember(prior.Concat(ListIPs(false)));
        }
    }
    static HashSet<string> LegacySnapshot(HashSet<string> shared) {
        string boundary=File.ReadAllText(Legacy).Trim();
        if(boundary=="baseline") return shared;
        string url="https://api.github.com/repos/henrycraythorne/RDPGuard/commits?sha=blocklist&path=shared.txt&per_page=1&until="+Uri.EscapeDataString(boundary);
        var commits=new JavaScriptSerializer().Deserialize<Dictionary<string,object>[]>(FetchText(url,131072));
        if(commits.Length==0) return shared;
        string rev=(string)commits[0]["sha"];
        if(!System.Text.RegularExpressions.Regex.IsMatch(rev,@"\A[0-9a-f]{40}\z")) throw new FormatException("Invalid blocklist commit.");
        string sha;
        return DecodeList(FetchText(Endpoint+"?ref="+rev,2000000),out sha);
    }
    static int ImportIPs(HashSet<string> shared,LocalNetworks local=null,bool fleet=false) {
        local=local??LocalNetworks.Read();
        // Fetch historical data outside the file lock. Re-read local lists after the network call.
        if(fleet && File.Exists(Legacy)) throw new IOException("Waiting for legacy unblock migration.");
        var prior=File.Exists(Legacy)?LegacySnapshot(shared):null;
        using(ListLock()) {
            string raw=File.ReadAllText(Block);
            var current=Parse(raw);
            if(prior!=null && File.Exists(Legacy)) {
                Remember(prior.Except(ListIPs(true)).Where(ip=>!local.Contains(ip)));
                File.Delete(Legacy);
            }
            var excluded=Known();
            excluded.UnionWith(current);
            var trusted=ListIPs(true);
            excluded.UnionWith(trusted);
            var add=shared.Except(excluded).Where(ip=>!local.Contains(ip)).OrderBy(x=>x).ToArray();
            if(fleet && current.Count+add.Length>65536) throw new IOException("Fleet exceeds report capacity.");
            if(add.Length>0) {
                File.WriteAllText(Block+".tmp",raw+Environment.NewLine+String.Join(Environment.NewLine,add.Select(ip=>Sourced(ip,fleet?"fleet":"github")))+Environment.NewLine);
                if(File.ReadAllText(Block)!=raw || !trusted.SequenceEqual(ListIPs(true)))
                    throw new IOException("Lists changed during import.");
                File.Replace(Block+".tmp",Block,null);
            }
            Remember(current.Concat(add));
            return add.Length;
        }
    }
    static void StoreKey(string token,string target=KeyFile) {
        var principal=new WindowsPrincipal(WindowsIdentity.GetCurrent());
        if(!WindowsIdentity.GetCurrent().IsSystem && !principal.IsInRole(WindowsBuiltInRole.Administrator)) throw new UnauthorizedAccessException("Run as administrator to save a token.");
        var acl=new FileSecurity(); acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{WellKnownSidType.LocalSystemSid,WellKnownSidType.BuiltinAdministratorsSid})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid,null),FileSystemRights.FullControl,AccessControlType.Allow));
        var data=ProtectedData.Protect(Encoding.UTF8.GetBytes(token),null,DataProtectionScope.LocalMachine);
        string tmp=target+"."+Guid.NewGuid().ToString("N");
        using(var file=new FileStream(tmp,FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.None,acl))
            file.Write(data,0,data.Length);
        if(File.Exists(target)) File.Replace(tmp,target,null);
        else File.Move(tmp,target);
    }
    internal static bool Configured { get { return File.Exists(KeyFile); } }
    internal static void DisableSharing() { File.Delete(KeyFile); }
    internal static void ConfigureSharing(string token) {
        if(String.IsNullOrWhiteSpace(token) || !token.StartsWith("github_pat_",StringComparison.Ordinal) ||
            token.Length<=11 || token.Any(c=>!Char.IsLetterOrDigit(c) && c!='_'))
            throw new ArgumentException("Expected a fine-grained GitHub token.");
        string sha;
        DecodeList(Request(token,null),out sha);
        StoreKey(token);
    }
    const string PendingImport="Import.pending";
    static HashSet<string> ReadPublicList() {
        string sha;
        return DecodeList(Request(null,null),out sha);
    }
    static void InstallImport(Func<HashSet<string>> download,bool report=true) {
        string message;
        try {
            int count=ImportIPs(download());
            File.Delete(PendingImport);
            message="Shared list imported. New local blocks: "+count;
        } catch(Exception ex) {
            File.WriteAllText(PendingImport,DateTime.UtcNow.ToString("o"));
            message="Shared import deferred ("+ex.GetType().Name+"). Local monitoring continues. Will retry in five minutes.";
        }
        if(report) Console.WriteLine(message);
        Log(message);
    }
    static void SharingCommand(string command) {
        if(command=="--install-import" || command=="--upgrade-import") {
            if(command=="--upgrade-import") PrepareLegacyImport();
            InstallImport(ReadPublicList);
            return;
        }
        if(command=="--disable-sharing") { DisableSharing(); Console.WriteLine("Publishing disabled."); return; }
        string token=null;
        if(command=="--configure") {
            Console.WriteLine("Publishing merges all eligible blocked addresses into PUBLIC Git history.");
            Console.Write("Paste a fine-grained GitHub token for RDPGuard only (hidden), then Enter: ");
            var input=new StringBuilder();
            while(true) {
                var key=Console.ReadKey(true);
                if(key.Key==ConsoleKey.Enter) break;
                if(key.Key==ConsoleKey.Backspace) { if(input.Length>0) input.Length--; }
                else if(!Char.IsControl(key.KeyChar)) input.Append(key.KeyChar);
            }
            Console.WriteLine();
            token=input.ToString().Trim(); input.Clear();
            ConfigureSharing(token);
            Console.WriteLine("Publishing configured. Check Guard.log after the first write.");
            return;
        }
        var shared=ReadPublicList();
        Console.WriteLine("Shared public IPs: "+shared.Count);
        if(command=="--import") {
            Console.WriteLine("New local blocks: "+ImportIPs(shared));
            File.Delete(PendingImport);
        }
    }
    static HashSet<string> Publishable(bool forFleet=false) {
        var local=LocalNetworks.Read();
        var ips=Eligible(ListIPs(false),ListIPs(true));
        if(!forFleet) foreach(string line in File.ReadLines(Block))
            if(line.Contains("# source=targeted ") || line.Contains("# source=fleet "))
                ips.Remove(Address(line.Split('#')[0].Trim()));
        ips.RemoveWhere(local.Contains);
        return ips;
    }
    static TimeSpan ImportInterval() {
        return File.Exists(PendingImport)?TimeSpan.FromMinutes(5):TimeSpan.FromHours(1);
    }
    void ImportLoop() {
        do {
            try { InstallImport(ReadPublicList,false); }
            catch(Exception ex) { Log("GitHub import error: "+ex.GetType().Name); }
        } while(!stop.WaitOne(ImportInterval()));
    }
    void PublishLoop() {
        HashSet<string> sent=null;
        DateTime next=DateTime.MinValue;
        do {
            try {

                if(!File.Exists(KeyFile)) { sent=null; continue; }
                HashSet<string> local;
                using(ListLock()) local=Publishable();
                if(local.Count==0 || (sent!=null && sent.SetEquals(local) && DateTime.UtcNow<next)) continue;
                string token=Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(KeyFile),null,DataProtectionScope.LocalMachine));
                for(int attempt=0;attempt<3;attempt++) {
                    string json=Request(token,null);
                    using(ListLock()) local=Publishable();
                    string body=Merge(json,local);
                    if(body==null || !File.Exists(KeyFile) || stop.WaitOne(0)) break;
                    try { Request(token,body); Log("Shared list merged on GitHub."); break; }
                    catch(WebException ex) {
                        var res=ex.Response as HttpWebResponse;
                        if(res==null || res.StatusCode!=HttpStatusCode.Conflict || attempt==2) throw;
                        res.Dispose();
                        if(stop.WaitOne(1000)) return;
                    }
                }
                sent=local; next=DateTime.UtcNow.AddHours(1);
            } catch(WebException ex) {
                using(var response=ex.Response as HttpWebResponse)
                    Log("GitHub publishing failed: "+(response==null?ex.Status.ToString():response.StatusCode.ToString())+". Retrying.");
            } catch(Exception ex) { Log("GitHub publishing failed: "+ex.GetType().Name+". Retrying."); }
        } while(!stop.WaitOne(60000));
    }
    static void TestSharing() {
        foreach(string bad in new[]{"","github_pat_","wrong format"}) {
            try { ConfigureSharing(bad); Check(false); } catch(ArgumentException) {}
        }
        var local=Eligible(new[]{"8.8.8.8","1.1.1.1","10.0.0.5","100.64.0.1","fc00::1","2001:db8::1","fe80::1","192.168.1.1","172.16.1.1","203.0.113.2"},new[]{"1.1.1.1"});
        Check(local.SetEquals(new[]{"8.8.8.8"}) && PublicIP("2606:4700:4700::1111"));
        var js=new JavaScriptSerializer();
        string json=js.Serialize(new {sha="test",encoding="base64",content=Convert.ToBase64String(Encoding.UTF8.GetBytes("9.9.9.9\n"))});
        var put=js.Deserialize<Dictionary<string,object>>(Merge(json,local));
        Check((string)put["branch"]=="blocklist" && (string)put["sha"]=="test");
        put["encoding"]="base64"; string sha;
        Check(DecodeList(js.Serialize(put),out sha).SetEquals(new[]{"8.8.8.8","9.9.9.9"}));
        Check(Merge(js.Serialize(put),local)==null);
        Console.WriteLine("Passed public IP filtering, trust exclusions, merging and duplicate suppression.");
    }
}
