using System;
using System.IO;
using System.Net;
using System.Linq;
using System.Threading;
using System.Text;

partial class Guard {
    internal static readonly Version Current = typeof(Guard).Assembly.GetName().Version;
    internal static FileStream ListLock() {
        for(int i=0;;i++) {
            try { return new FileStream("Lists.lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None); }
            catch(IOException) { if(i>=30) throw; Thread.Sleep(50); }
        }
    }
    const string AddedTag=" # added=";
    static string Stamped(string ip) {
        return ip+AddedTag+DateTime.UtcNow.ToString("o",System.Globalization.CultureInfo.InvariantCulture);
    }
    static string Sourced(string ip,string origin) { return Stamped(ip+" # source="+origin); }
    // Read the machine configuration even when RDP redirects the session time zone.
    internal static TimeZoneInfo ServerZone() {
        try {
            using(var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\TimeZoneInformation")) {
                if(key==null) return TimeZoneInfo.Local;
                string id=((string)key.GetValue("TimeZoneKeyName","")).TrimEnd('\0');
                var zone=TimeZoneInfo.FindSystemTimeZoneById(id);
                if(Convert.ToInt32(key.GetValue("DynamicDaylightTimeDisabled",0))!=0)
                    return TimeZoneInfo.CreateCustomTimeZone(id,zone.BaseUtcOffset,id,id);
                return zone;
            }
        } catch(TimeZoneNotFoundException) { return TimeZoneInfo.Local; }
        catch(InvalidTimeZoneException) { return TimeZoneInfo.Local; }
        catch(System.Security.SecurityException) { return TimeZoneInfo.Local; }
        catch(UnauthorizedAccessException) { return TimeZoneInfo.Local; }
    }
    internal static string ServerTime(DateTime utc,TimeZoneInfo zone) {
        return TimeZoneInfo.ConvertTimeFromUtc(utc,zone).ToString("yyyy-MM-dd HH:mm:ss",System.Globalization.CultureInfo.InvariantCulture);
    }
    internal static string LocalStatus(string text,TimeZoneInfo zone) {
        int pos=text.LastIndexOf(" | ",StringComparison.Ordinal);
        DateTime utc;
        if(pos<0 || !DateTime.TryParseExact(text.Substring(pos+3).Trim(),"yyyy-MM-dd HH:mm 'UTC'",
            System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.AssumeUniversal |
            System.Globalization.DateTimeStyles.AdjustToUniversal,out utc)) return text;
        return text.Substring(0,pos).TrimEnd()+"   |   "+ServerTime(utc,zone).Substring(0,16)+" server time";
    }
    internal static Tuple<string,string>[] Rows(bool allow,TimeZoneInfo zone=null,System.Collections.Generic.Dictionary<string,long> times=null) {
        if(times!=null) times.Clear();
        zone=zone??ServerZone();
        var rows=new System.Collections.Generic.Dictionary<string,DateTime?>();
        foreach(string line in File.ReadAllLines(allow?Trust:Block)) {
            string value=line.Split('#')[0].Trim();
            if(value.Length==0) continue;
            string ip=Address(value);
            if(ip==null) throw new FormatException("Invalid IP entry: "+value);
            if(rows.ContainsKey(ip)) continue;
            int pos=line.IndexOf(AddedTag,StringComparison.Ordinal);
            DateTime utc;
            DateTime? added=null;
            if(pos>=0 && DateTime.TryParseExact(line.Substring(pos+AddedTag.Length).Trim(),"o",
                System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.RoundtripKind,out utc)
                && utc.Kind==DateTimeKind.Utc)
                added=utc;
            rows.Add(ip,added);
            if(times!=null && added.HasValue) times[ip]=added.Value.Ticks;
        }
        // Order before formatting so clock changes and sub-second times retain their true order.
        var ordered=allow ? rows.OrderBy(x=>x.Key,StringComparer.Ordinal)
                          : rows.OrderByDescending(x=>x.Value).ThenBy(x=>x.Key,StringComparer.Ordinal);
        return ordered.Select(x=>Tuple.Create(x.Key,x.Value.HasValue?ServerTime(x.Value.Value,zone):"Unknown")).ToArray();
    }
    internal static Tuple<string,string>[] FilterRows(Tuple<string,string>[] rows,string query) {
        string q=query.Trim();
        if(q.Length==0) return rows;
        string exact=Address(q);
        return rows.Where(row=>exact!=null ? row.Item1==exact :
            row.Item1.IndexOf(q,StringComparison.OrdinalIgnoreCase)>=0).ToArray();
    }
    internal static string[] ListIPs(bool allow) {
        return Parse(File.ReadAllText(allow?Trust:Block)).OrderBy(x=>x).ToArray();
    }
    internal static void Edit(bool allow,bool add,string input,bool remote=false) {
        string ip=Address(input.Trim());
        if(ip==null) throw new FormatException("Enter a single valid IPv4 or IPv6 address.");
        using(ListLock()) {
            string path=allow?Trust:Block;
            var lines=File.ReadAllLines(path).ToList();
            var values=Parse(String.Join("\n",lines));
            if(add) {
                if(!allow && LocalNetworks.Read().Contains(ip)) throw new InvalidOperationException("This IP is automatically allowed on a local interface.");
                if(ListIPs(!allow).Contains(ip)) throw new InvalidOperationException("Remove this IP from the other list first.");
                if(!values.Add(ip)) {
                    if(remote) return;
                    throw new InvalidOperationException("This address is already listed.");
                }
                lines.Add(allow?Stamped(ip):Sourced(ip,remote?"targeted":"local"));
            } else {
                if(!values.Contains(ip)) {
                    if(!allow && ReleaseTimer(ip)) return;
                    if(remote && !allow) { Remember(new[]{ip}); return; }
                    throw new InvalidOperationException("Address already removed.");
                }
                if(!allow) Remember(new[]{ip});
                lines.RemoveAll(line=>Address(line.Split('#')[0].Trim())==ip);
            }
            File.WriteAllLines(path+".tmp",lines,new UTF8Encoding(false));
            File.Replace(path+".tmp",path,null);
            if(!allow && add) Remember(new[]{ip});
        }
    }
    internal static Version ParseVersion(string text) {
        Version latest;
        if(!Version.TryParse(text.Trim(),out latest) || latest.Build<0 || latest.Revision!=-1)
            throw new FormatException("Expected major.minor.patch");
        return latest;
    }
    static string CompareVersion(string text) {
        Version latest=ParseVersion(text);
        return latest>Current ? "Update available: v"+latest : "Up to date";
    }
    internal sealed class Candidate {
        public string Revision;
        public Version Version;
    }
    static string FetchText(string url,int limit) {
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var req=(HttpWebRequest)WebRequest.Create(url);
        req.CachePolicy=new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
        req.Headers[HttpRequestHeader.CacheControl]="no-cache, no-store";
        req.Timeout=12000; req.ReadWriteTimeout=10000; req.AllowAutoRedirect=false;
        req.UserAgent="RDPGuard-VersionCheck"; req.UseDefaultCredentials=false;
        using(var res=(HttpWebResponse)req.GetResponse())
        using(var reader=new StreamReader(res.GetResponseStream())) {
            if(res.StatusCode!=HttpStatusCode.OK) throw new IOException("GitHub lookup failed.");
            var buf=new char[limit+1]; int n=reader.ReadBlock(buf,0,buf.Length);
            if(n>limit) throw new FormatException("Unexpected GitHub response size.");
            return new string(buf,0,n);
        }
    }
    internal static Candidate FindRelease() {
        string json=FetchText("https://api.github.com/repos/henrycraythorne/RDPGuard/git/ref/heads/main?check="+Guid.NewGuid().ToString("N"),8192);
        var serializer=new System.Web.Script.Serialization.JavaScriptSerializer();
        var response=serializer.Deserialize<System.Collections.Generic.Dictionary<string,object>>(json);
        var target=(System.Collections.Generic.Dictionary<string,object>)response["object"];
        string sha=(string)target["sha"];
        if((string)response["ref"]!="refs/heads/main" || (string)target["type"]!="commit" ||
            !System.Text.RegularExpressions.Regex.IsMatch(sha,@"\A[0-9a-f]{40}\z")) throw new FormatException("Invalid main commit.");
        string version=FetchText("https://raw.githubusercontent.com/henrycraythorne/RDPGuard/"+sha+"/version.txt",64);
        return new Candidate {Revision=sha,Version=ParseVersion(version)};
    }
    internal static Version FetchLatest() { return FindRelease().Version; }
    internal static System.Diagnostics.ProcessStartInfo UpdateCommand(Candidate release,int managerPid) {
        if(release.Version<=Current || !System.Text.RegularExpressions.Regex.IsMatch(release.Revision,@"\A[0-9a-f]{40}\z"))
            throw new ArgumentException("Invalid release.");
        string script=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Deploy.ps1");
        if(!File.Exists(script)) throw new FileNotFoundException("Missing installed Deploy.ps1.");
        return new System.Diagnostics.ProcessStartInfo {
            FileName=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
            Arguments="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+script+"\" -Revision "+release.Revision+
                " -ExpectedVersion "+release.Version+(managerPid==0?" -Automatic":" -ManagerPid "+managerPid),
            WorkingDirectory=AppDomain.CurrentDomain.BaseDirectory, UseShellExecute=false,CreateNoWindow=true
        };
    }
    void CheckUpdates() {
        do {
            try {
                var release=FindRelease();
                bool newer=release.Version>Current;
                string status=newer?"Verifying signed v"+release.Version:"Up to date";
                if(stop.WaitOne(0)) return;
                File.WriteAllText("UpdateStatus.txt",status+"   |   "+DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm")+" UTC");
                Log(status+" at "+release.Revision);
                if(newer && !File.Exists("Manager.update")) {
                    // A separate process must survive the service stop during replacement.
                    using(var helper=System.Diagnostics.Process.Start(UpdateCommand(release,0))) {
                        if(helper==null) throw new IOException("Updater failed to start.");
                        while(!helper.WaitForExit(1000)) if(stop.WaitOne(0)) return;
                        if(helper.ExitCode!=0) throw new IOException("Deployment failed. See Update.log.");
                    }
                }
            } catch(Exception ex) {
                string status="Update failed ("+ex.GetType().Name+"). See Guard.log and Update.log";
                Log(status+" "+ex.Message);
                try { File.WriteAllText("UpdateStatus.txt",status); } catch(IOException) {}
            }
        } while(!stop.WaitOne(TimeSpan.FromHours(1)));
    }
    static void TestChanges() {
        Check(CompareVersion(Current.ToString(3))=="Up to date");
        Check(CompareVersion("99.0.0").StartsWith("Update available"));
        try { CompareVersion("invalid"); Check(false); } catch(FormatException) {}
        string cwd=Directory.GetCurrentDirectory();
        string tmp=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString())).FullName;
        try {
            Directory.SetCurrentDirectory(tmp);
            File.WriteAllLines(Block,new[]{
                "192.0.2.2",
                "192.0.2.1 # added=2026-01-01T00:00:00.0000010Z",
                "2001:db8::4 # added=2026-01-02T00:00:00.0000000Z",
                "192.0.2.11 # added=2026-01-01T00:00:00.0000020Z"});
            var sorted=Rows(false);
            Check(sorted.Select(r=>r.Item1).SequenceEqual(new[]{"2001:db8::4","192.0.2.11","192.0.2.1","192.0.2.2"}));
            Check(FilterRows(sorted," 192.0.2.1 ").Single().Item1=="192.0.2.1");
            Check(FilterRows(sorted,"192.0.2.").Length==3 && FilterRows(sorted,"DB8").Length==1);
            Check(FilterRows(sorted,"2001:0DB8:0:0:0:0:0:4").Single().Item1=="2001:db8::4");
            Check(FilterRows(sorted,"::ffff:192.0.2.11").Single().Item1=="192.0.2.11");
            Check(FilterRows(sorted,"missing").Length==0 && FilterRows(sorted,"").SequenceEqual(sorted));
            Console.WriteLine("Passed newest-first order, unknown dates last, exact and partial IP search and clearing.");
            File.WriteAllText(Block,"# comment\r\n192.0.2.5");
            var testZone=TimeZoneInfo.CreateCustomTimeZone("test",TimeSpan.FromMinutes(330),"test","test");
            File.WriteAllText(Trust,"2001:db8::3 # added=2026-12-31T21:34:56.0000000Z");
            Check(Rows(true,testZone).Single().Item2=="2027-01-01 03:04:56");
            Check(LocalStatus("Up to date   |   2026-12-31 21:34 UTC",testZone).EndsWith("2027-01-01 03:04 server time"));
            File.WriteAllText(Trust,"");
            Console.WriteLine("Passed server-local timestamp conversion and date rollover. Server zone: "+ServerZone().Id);
            Edit(true,true,"2001:db8::1");
            try { Edit(false,true,"2001:db8::1"); Check(false); } catch(InvalidOperationException) {}
            Edit(false,true,"192.0.2.6"); Edit(false,false,"::ffff:192.0.2.5");
            Check(ListIPs(false).Single()=="192.0.2.6" && ListIPs(true).Single()=="2001:db8::1");
            Check(Rows(true).Single().Item2!="Unknown" && Rows(false).Single().Item2!="Unknown");
            Check(Parse(Stamped("192.0.2.5")).Single()=="192.0.2.5");
            Edit(true,false,"2001:db8::1"); Check(ListIPs(true).Length==0);
        } finally {
            Directory.SetCurrentDirectory(cwd);
            foreach(string file in new[]{Block,Trust,Ledger,"Lists.lock"}) File.Delete(Path.Combine(tmp,file));
            Directory.Delete(tmp);
        }
        Console.WriteLine("Passed version checks and manager add, conflict and removal tests.");
    }
}
