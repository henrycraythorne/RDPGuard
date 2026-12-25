using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.ServiceProcess;
using System.Threading;
using System.Xml.Linq;
[assembly: System.Reflection.AssemblyVersion("3.8.0.0")]

partial class Guard : ServiceBase {
    const string Block = "BlockedIPs.txt", Trust = "TrustedIPs.txt", State = "History.xml";
    const string Group = "RdpGuard.Local.1";
    static bool network;
    static void Log(string message) {
        try {
            if (File.Exists("Guard.log") && new FileInfo("Guard.log").Length > 4194304) {
                File.Delete("Guard.old.log");
                File.Move("Guard.log","Guard.old.log");
            }
            File.AppendAllText("Guard.log",DateTime.UtcNow.ToString("o")+" "+message+Environment.NewLine);
        } catch { }
    }
    static string Address(string s) {
        IPAddress a;
        if (String.IsNullOrWhiteSpace(s) || s.Contains("%") || !IPAddress.TryParse(s,out a)) return null;
        if (!s.Contains(":") && a.ToString()!=s) return null;
        if (a.IsIPv4MappedToIPv6) a=a.MapToIPv4();
        byte first=a.GetAddressBytes()[0];
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.IPv6Any) || a.IsIPv6Multicast ||
            (a.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork && (first==0 || first>=224))) return null;
        return a.ToString();
    }
    static HashSet<string> Parse(string input) {
        var result=new HashSet<string>();
        foreach(string line in input.Split('\n')) {
            string s=line.Split('#')[0].Trim();
            if(s=="") continue;
            string ip=Address(s);
            if(ip==null) throw new FormatException("Invalid IP entry: "+s);
            result.Add(ip);
        }
        return result;
    }
    static string Source(string xml) {
        string type=null,ip=null;
        foreach(var d in XElement.Parse(xml).Descendants().Where(x=>x.Name.LocalName=="Data")) {
            string name=(string)d.Attribute("Name");
            if(name=="LogonType") type=d.Value;
            if(name=="IpAddress") ip=d.Value;
        }
        return type=="10" || (network && type=="3") ? Address(ip) : null;
    }
    class History {
        public long cursor;
        public Rules rules=new Rules();
        public Dictionary<string,Pause> pauses=new Dictionary<string,Pause>();
        public DateTime saved;
        public Dictionary<string,List<long>> hits=new Dictionary<string,List<long>>();
        public bool Hit(string ip,long time) {
            Pause p;
            if(pauses.TryGetValue(ip,out p) && time<p.End) return false;
            List<long> list;
            if(!hits.TryGetValue(ip,out list)) hits[ip]=list=new List<long>();
            list.Add(time);
            if(list.Count<rules.Failures) return false;
            hits.Remove(ip);
            int count=p==null?0:p.Count;
            if(count<rules.Releases) {
                pauses[ip]=new Pause{Start=time,End=time+TimeSpan.FromMinutes(rules.Minutes).Ticks,Count=count+1};
                return false;
            }
            pauses.Remove(ip);
            return true;
        }
        public void Save() {
            var root=new XElement("History",new XAttribute("cursor",cursor),new XAttribute("fullScan",1),new XAttribute("lifetime",1),
                pauses.Select(pair=>pair.Value.Serialize(pair.Key)),
                hits.SelectMany(pair=>pair.Value.Select(t=>new XElement("Hit",new XAttribute("ip",pair.Key),t))));
            root.Save(State+".tmp");
            if(File.Exists(State)) File.Replace(State+".tmp",State,null);
            else File.Move(State+".tmp",State);
            saved=File.GetLastWriteTimeUtc(State);
        }
        public static History Load() {
            var h=new History();
            if(File.Exists(State)) {
                h.saved=File.GetLastWriteTimeUtc(State);
                var root=XElement.Load(State);
                if((string)root.Attribute("lifetime")!="1") return h; // Rebuild once from retained events.
                h.cursor=(long)root.Attribute("cursor");
                foreach(var e in root.Elements("Pause")) h.pauses[(string)e.Attribute("ip")]=Pause.Read(e);
                foreach(var e in root.Elements("Hit")) {
                    string ip=(string)e.Attribute("ip");
                    if(!h.hits.ContainsKey(ip)) h.hits[ip]=new List<long>();
                    h.hits[ip].Add((long)e);
                }
            }
            return h;
        }
    }
    const string Failure="Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4625";
    static long Latest(string channel) {
        var query=new EventLogQuery(channel,PathType.LogName,"*") { ReverseDirection=true };
        using(var reader=new EventLogReader(query))
        using(var e=reader.ReadEvent()) return e==null?0:e.RecordId.Value;
    }
    static EventLogReader OpenFailures(string channel,long after,long end) {
        string xpath="*[System["+Failure+" and EventRecordID > "+after+" and EventRecordID <= "+end+"]]";
        return new EventLogReader(new EventLogQuery(channel,PathType.LogName,xpath));
    }
    static void Probe(string channel) {
        using(var reader=OpenFailures(channel,0,Math.Max(1,Latest(channel))))
        using(var e=reader.ReadEvent()) { if(e!=null) Source(e.ToXml()); }
    }
    EventLogReader backlog;
    long until;
    bool scanning=true;
    void ClearReader() {
        if(backlog!=null) backlog.Dispose();
        backlog=null;
    }
    static bool ResetExempt(History h,HashSet<string> blocked,HashSet<string> trusted) {
        bool changed=false;
        foreach(string ip in trusted) changed |= h.pauses.Remove(ip);
        foreach(string ip in blocked) changed |= h.pauses.Remove(ip);
        foreach(string ip in trusted) changed |= h.hits.Remove(ip);
        foreach(string ip in blocked) changed |= h.hits.Remove(ip);
        return changed;
    }
    bool ReadEvents(History h, HashSet<string> blocked,HashSet<string> trusted,List<string> additions,LocalNetworks local) {
        long old=h.cursor;
        bool reset=ResetExempt(h,blocked,trusted);
        if(backlog==null) {
            until=Latest("Security");
            if(until<h.cursor) { h.cursor=0; scanning=true; Log("Security log reset. Rescanning retained records."); }
            if(until==h.cursor) { scanning=false; return reset || old!=until; }
            if(scanning) Log("Scanning Security records after "+h.cursor+" through "+until);
            // Small live deltas can be read directly from the tail without scanning the whole channel.
            if(h.cursor>0 && until-h.cursor<=2048) {
                var recent=new List<Tuple<long,long,string>>();
                var tail=new EventLogQuery("Security",PathType.LogName,"*") { ReverseDirection=true };
                using(var reader=new EventLogReader(tail)) {
                    while(true) using(var e=reader.ReadEvent()) {
                        if(e==null || e.RecordId.Value<=h.cursor) break;
                        if(e.RecordId.Value>until || e.Id!=4625 || e.ProviderName!="Microsoft-Windows-Security-Auditing") continue;
                        recent.Add(Tuple.Create(e.RecordId.Value,e.TimeCreated.Value.ToUniversalTime().Ticks,Source(e.ToXml())));
                    }
                }
                recent.Reverse();
                bool matched=Apply(h,blocked,trusted,additions,recent,local);
                h.cursor=until;
                scanning=false;
                return matched || reset;
            }
            backlog=OpenFailures("Security",h.cursor,until);
        }
        var records=new List<Tuple<long,long,string>>();

        while(records.Count<1024) using(var e=backlog.ReadEvent()) {
            if(e==null) { ClearReader(); break; }
            long reference=e.TimeCreated.Value.ToUniversalTime().Ticks;
            records.Add(Tuple.Create(e.RecordId.Value,reference,Source(e.ToXml())));
        }
        bool changed=Apply(h,blocked,trusted,additions,records,local);
        if(backlog==null) {
            h.cursor=until;
            if(scanning) Log("Retained Security log scanned through "+until);
            scanning=false;

        }
        return reset || changed || old!=h.cursor;
    }
    static bool Apply(History h,HashSet<string> blocked,HashSet<string> trusted,List<string> additions,IEnumerable<Tuple<long,long,string>> records,LocalNetworks local=null) {
        bool seen=false;
        foreach(var item in records) {
            if(item.Item1<=h.cursor) continue;
            seen=true;
            h.cursor=item.Item1;
            string ip=item.Item3;
            if(ip==null || trusted.Contains(ip) || blocked.Contains(ip) || (local!=null && local.Contains(ip))) continue;
            if(h.Hit(ip,item.Item2)) { additions.Add(ip); blocked.Add(ip); }
        }
        return seen;
    }
    static dynamic Com(string name) { return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg."+name,true)); }
    static Dictionary<string,string> Plan(IEnumerable<string> ips) {
        var result=new Dictionary<string,string>();
        int i=0;
        foreach(var batch in ips.GroupBy(ip=>i++/100))
            foreach(string direction in new[]{"Inbound","Outbound"})
                result.Add("RdpGuard "+direction+" "+batch.Key,String.Join(",",batch));
        return result;
    }
    const int AnyProtocol=256;
    static int Direction(string name) { return name.StartsWith("RdpGuard Inbound ")?1:2; }
    static object MakeRule(string name,string addresses) {
        dynamic r=Com("FwRule");
        r.Name=name; r.Grouping=Group; r.Protocol=AnyProtocol;
        r.Direction=Direction(name); r.Action=0; r.Profiles=Int32.MaxValue;
        r.RemoteAddresses=addresses; r.Enabled=true;
        return r;
    }
    static void Sync(HashSet<string> ips) {
        dynamic rules=Com("FwPolicy2").Rules;
        var owned=new List<object>();
        foreach(dynamic rule in rules) if(rule.Grouping==Group) owned.Add(rule);
        Reconcile(ips,owned,r=>rules.Add((dynamic)r),name=>rules.Remove(name));
    }
    static void Reconcile(HashSet<string> ips,System.Collections.IEnumerable rules,Action<object> add,Action<string> remove) {
        var existing=new Dictionary<string,object>();
        foreach(dynamic rule in rules) if(rule.Grouping==Group) existing[(string)rule.Name]=rule;
        var wanted=Plan(ips);
        foreach(var pair in wanted) {
            if(!existing.ContainsKey(pair.Key)) {
                add(MakeRule(pair.Key,pair.Value));
                continue;
            }
            dynamic r=existing[pair.Key];
            if(r.Protocol!=AnyProtocol || r.Direction!=Direction(pair.Key) || r.Action!=0) {
                object replacement=MakeRule(pair.Key,pair.Value);
                remove(pair.Key);
                add(replacement);
                continue;
            }
            if(r.Profiles!=Int32.MaxValue) r.Profiles=Int32.MaxValue;
            if(!SameAddresses((string)r.RemoteAddresses,pair.Value)) r.RemoteAddresses=pair.Value;
            if(!r.Enabled) r.Enabled=true;
        }
        // Retire old TCP/UDP rules only after both new directions have been added.
        foreach(string key in existing.Keys.Except(wanted.Keys)) remove(key);
    }
    static bool SameAddresses(string actual,string desired) {
        var set=new HashSet<string>();
        foreach(string entry in actual.Split(',')) {
            var range=entry.Split('-');
            if(range.Length>1 && (range.Length!=2 || range[0]!=range[1])) return false;
            var parts=range[0].Split('/');
            if(parts.Length>1 && parts[1]!="255.255.255.255" && parts[1]!="32" && parts[1]!="128") return false;
            set.Add(Address(parts[0]));
        }
        return set.SetEquals(desired.Split(','));
    }
    History history;
    HashSet<string> applied;
    DateTime next;

    void Tick() {
        using (ListLock()) Scan();
    }
    string lastNetworks;
    HashSet<string> recorded;
    void Scan() {
        var local=LocalNetworks.Read();
        string raw=File.ReadAllText(Block);
        var blocked=Parse(raw);
        var trusted=Parse(File.ReadAllText(Trust));
        try {
            if(history==null || (File.Exists(State) && history.saved!=File.GetLastWriteTimeUtc(State))) history=History.Load();
            history.rules=LoadRules();
            var additions=new List<string>();
            string signature=String.Join(",",local.Names);
            bool changed=false;
            if(lastNetworks!=signature) {
                foreach(var ip in history.hits.Keys.Where(local.Contains).ToArray()) changed|=history.hits.Remove(ip);
                foreach(var ip in history.pauses.Keys.Where(local.Contains).ToArray()) changed|=history.pauses.Remove(ip);
            }
            changed|=ReadEvents(history,blocked,trusted,additions,local);
            if(additions.Count>0) {
                using(var file=new FileStream(Block,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                using(var reader=new StreamReader(file)) {
                    if(reader.ReadToEnd()!=raw || !Parse(File.ReadAllText(Trust)).SetEquals(trusted))
                        throw new IOException("Lists edited during scan. Retrying.");
                    using(var writer=new StreamWriter(file,reader.CurrentEncoding)) {
                        writer.WriteLine();
                        foreach(string ip in additions) writer.WriteLine(Sourced(ip,"detected"));
                    }
                }
                foreach(string ip in additions) Log("Added "+ip+" after reaching the failed logon threshold");
            }
            if(changed) history.Save();
            lastNetworks=signature;
        } catch(Exception ex) {
            ClearReader(); history=null; Log("Monitor error: "+ex.Message);
            blocked=Parse(File.ReadAllText(Block));
        }
        if(recorded==null || !recorded.SetEquals(blocked)) {
            try {
                Remember(blocked);
                recorded=new HashSet<string>(blocked);
            } catch(Exception ex) { Log("Could not save block history: "+ex.Message); }
        }
        // Timed blocks are local firewall state only, never permanent imports or publications.
        if(history!=null) {
            long now=DateTime.UtcNow.Ticks;
            foreach(var pair in history.pauses) if(pair.Value.End>now) blocked.Add(pair.Key);
        } else blocked.UnionWith(ActiveTimers().Keys);
        blocked.ExceptWith(trusted);
        blocked.RemoveWhere(local.Contains);

        if(applied==null || !applied.SetEquals(blocked) || DateTime.UtcNow>=next) {
            Sync(blocked);
            if(applied==null || !applied.SetEquals(blocked))
                Log("Firewall synchronized: "+blocked.Count+" blocked inbound and outbound on all protocols");
            applied=blocked; next=DateTime.UtcNow.AddMinutes(1);
        }
    }
    readonly ManualResetEvent stop=new ManualResetEvent(false);
    Thread worker;
    protected override void OnStart(string[] args) {
        var updater=new Thread(new ThreadStart(CheckUpdates)) { IsBackground=true };
        updater.Start();
        var imports=new Thread(new ThreadStart(ImportLoop)) { IsBackground=true };
        imports.Start();
        var sharing=new Thread(new ThreadStart(PublishLoop)) { IsBackground=true };
        sharing.Start();
        new Thread(new ThreadStart(FleetLoop)) { IsBackground=true }.Start();
        worker=new Thread(delegate() {
            Log("Started. Include network logons: "+network);
            do {
                try { Tick(); } catch(Exception ex) { applied=null; Log("Error: "+ex.Message); }
            } while(!stop.WaitOne(backlog==null?3000:20));
            ClearReader();
        });
        worker.IsBackground=true; worker.Start();
    }
    protected override void OnStop() { stop.Set(); worker.Join(15000); }
    static void Check(bool ok) { if(!ok) throw new Exception("Test failed"); }
    static void TestRules() {
        var rules=new List<object>();
        foreach(string proto in new[]{"TCP","UDP"}) {
            dynamic old=Com("FwRule");
            old.Name="RdpGuard "+proto+" 0"; old.Grouping=Group;
            old.Protocol=proto=="TCP"?6:17; old.LocalPorts="3389";
            rules.Add(old);
        }
        var ips=new HashSet<string>{"192.0.2.1","2001:db8::1"};
        Action<string> remove=name=>rules.RemoveAll(o=>((dynamic)o).Name==name);
        Reconcile(ips,rules,rules.Add,remove);
        Check(rules.Count==2);
        var directions=new HashSet<int>();
        foreach(dynamic r in rules) {
            Check(r.Protocol==256 && r.Enabled && r.Profiles==Int32.MaxValue && r.Action==0);
            Check(SameAddresses((string)r.RemoteAddresses,String.Join(",",ips)));
            directions.Add((int)r.Direction);
        }
        Check(directions.SetEquals(new[]{1,2}));
        ips.Remove("192.0.2.1");
        Reconcile(ips,rules,rules.Add,remove);
        foreach(dynamic r in rules) Check(SameAddresses((string)r.RemoteAddresses,"2001:db8::1"));
        ips.Clear(); Reconcile(ips,rules,rules.Add,remove);
        Check(rules.Count==0);
        Console.WriteLine("Passed in-memory Windows Firewall tests: migration, all protocols, both directions, all profiles and removal.");
    }
    static void Test() {
        PortEntry.Test();
        TestNetworks();
        TestSharing();
        TestChanges();
        TestRules();
        string ip="192.0.2.1";
        string xml="<Event xmlns='urn:test'><EventData><Data Name='IpAddress'>::ffff:192.0.2.1</Data><Data Name='LogonType'>3</Data></EventData></Event>";
        Check(Source(xml)==null); network=true; Check(Source(xml)==ip);
        network=false; Check(Source(xml.Replace(">3<",">10<"))==ip);
        Check(Address("::1")==null && Address("127.0.0.1")==null && Address("*")==null && Address("-")==null);
        Check(Parse("# test\n"+ip+"\n"+ip+"\n2001:db8::1").Count==2);
        var h=new History();
        Check(Plan(new string[0]).Count==0 && Plan(Enumerable.Range(1,101).Select(n=>"192.0.2."+n)).Count==4);
        Check(SameAddresses(ip+"/255.255.255.255",ip));
        string cwd=Directory.GetCurrentDirectory();
        string tmp=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString())).FullName;
        try {
            Directory.SetCurrentDirectory(tmp);
            File.WriteAllText(State,"<History cursor=\x002799\x0027 />");
            Check(History.Load().cursor==0);
            File.WriteAllText(State,"<History cursor='88' fullScan='1'><Hit ip='192.0.2.1'>4</Hit></History>");
            Check(History.Load().cursor==0);
            long day=TimeSpan.FromDays(1).Ticks;
            var spaced=Enumerable.Range(1,7).Select(n=>Tuple.Create((long)n,day*n,ip)).ToArray();
            var b=new HashSet<string>();var t=new HashSet<string>();var a=new List<string>();
            Apply(h,b,t,a,spaced.Take(6)); Check(b.Count==0 && h.hits[ip].Count==6);
            h.Save(); h=History.Load();
            Apply(h,b,t,a,spaced);
            long now=day*7;
            for(int round=1;round<=3;round++) {
                h.Save();h=History.Load();
                Check(h.pauses[ip].Count==round && h.pauses[ip].End==now+TimeSpan.FromMinutes(10).Ticks);
                Check(!h.Hit(ip,h.pauses[ip].End-1) && !h.hits.ContainsKey(ip));
                now=h.pauses[ip].End;
                for(int j=0;j<6;j++) Check(!h.Hit(ip,now));
                Check(h.Hit(ip,now)==(round==3));
            }
            Check(!h.pauses.ContainsKey(ip) && !h.hits.ContainsKey(ip));
            h.rules=Rules.ParseRule("2,15,1");
            Check(!h.Hit(ip,now) && !h.Hit(ip,now+1));
            Check(h.pauses[ip].End==now+1+TimeSpan.FromMinutes(15).Ticks);
            t.Add(ip);Check(ResetExempt(h,b,t) && !h.pauses.ContainsKey(ip));
            Apply(h,b,t,a,spaced);Check(b.Count==0);
            SaveRules("3,5,0"); Check(LoadRules().ToString()=="3,5,0");File.Delete(RuleFile);
            Console.WriteLine("Passed seven total, three timed releases, fourth escalation, restart, expiry and custom rule tests.");
            File.WriteAllText(Block,"192.0.2.1\n");
            File.WriteAllText(Trust,"8.8.8.8\n");
            var sample=new HashSet<string>{"8.8.8.8","9.9.9.9"};
            InstallImport(delegate { throw new IOException("Simulated offline installation"); },false);
            Check(File.Exists(PendingImport) && Parse(File.ReadAllText(Block)).SetEquals(new[]{"192.0.2.1"}));
            Check(ImportInterval()==TimeSpan.FromMinutes(5));
            InstallImport(()=>sample,false);
            var imported=Rows(false).Single(r=>r.Item1=="9.9.9.9");
            Check(imported.Item2!="Unknown" && Rows(false).Single(r=>r.Item1==ip).Item2=="Unknown");
            Check(!File.Exists(PendingImport) && ImportIPs(sample)==0);
            Check(Rows(false).Contains(imported));
            var lan=new LocalNetworks();
            lan.Add(IPAddress.Parse("1.1.1.1"),24);
            Check(ImportIPs(new HashSet<string>{"1.1.1.1"},lan)==0);
            Check(Parse(File.ReadAllText(Block)).SetEquals(new[]{"192.0.2.1","9.9.9.9"}));
            Check(ImportInterval()==TimeSpan.FromHours(1));
            string trustBefore=File.ReadAllText(Trust);
            Edit(false,false,"::ffff:9.9.9.9");
            Check(Known().Contains("9.9.9.9"));
            var fake=new LocalNetworks();
            sample.Add("4.2.2.2");
            Check(ImportIPs(sample,fake)==1);
            Check(Parse(File.ReadAllText(Block)).SetEquals(new[]{"192.0.2.1","4.2.2.2"}));
            File.WriteAllText(Block,"192.0.2.1\n");
            PrepareLegacyImport();
            Check(!File.Exists(Legacy) && ImportIPs(sample,fake)==0);
            Check(File.ReadAllText(Trust)==trustBefore);
            Edit(false,true,"9.9.9.9");
            Check(Parse(File.ReadAllText(Block)).Contains("9.9.9.9"));
            Edit(false,false,"9.9.9.9");
            Check(ImportIPs(sample,fake)==0);
            File.Delete(Ledger);
            File.WriteAllText("Guard.log","2025-01-01T00:00:00.0000000Z Added 9.9.9.9 after five failures\n");
            PrepareLegacyImport();
            Check(Known().Contains("9.9.9.9") && File.ReadAllText(Legacy)=="baseline");
            Check(ImportIPs(sample,fake)==0);
            sample.Add("208.67.222.222");
            Check(ImportIPs(sample,fake)==1 && File.ReadAllText(Trust)==trustBefore);
            Check(Parse(File.ReadAllText(Block)).SetEquals(new[]{"192.0.2.1","208.67.222.222"}));
            Console.WriteLine("Passed hourly scheduling, retry, GUI and file removal, upgrade, trusted IP and new-only import tests.");
            Check(ImportIPs(new HashSet<string>{"9.9.9.9","8.8.8.8","8.8.4.4"},fake,true)==1);
            Check(!Publishable().Contains("8.8.4.4") && Publishable(true).Contains("8.8.4.4"));
            var job=new FleetJob{id=1,action="unblock",arg="8.8.4.4",expires=DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds()};
            System.Diagnostics.ProcessStartInfo cmd;
            Check(ApplyJob(job,out cmd)=="applied" && ImportIPs(new HashSet<string>{"8.8.4.4"},fake,true)==0);
            job.action="block";
            Check(ApplyJob(job,out cmd)=="applied" && !Publishable().Contains(job.arg));
            Check(FleetPayload().Contains("T"));
            foreach(string action in new[]{"profile-off","profile-on","uninstall","unknown"}) {
                job.action=action;job.arg=action=="uninstall"?"":"Public";
                Check(ApplyJob(job,out cmd)=="denied" && cmd==null);
            }
            Check(ProfileNumber("Private")==2 && ProfileNumber("Public")==4 && ProfileNumber("Domain")==1);
            job.action="temporary";job.arg="4.2.2.1,60";
            Check(ApplyJob(job,out cmd)=="applied" && ActiveTimers()["4.2.2.1"].Manual);
            Check(!Publishable().Contains("4.2.2.1") && !FleetPayload().Contains("4.2.2.1"));
            Edit(false,false,"4.2.2.1");
            Check(!ActiveTimers().ContainsKey("4.2.2.1"));
            job.action="rules";job.arg="9,20,2";
            Check(ApplyJob(job,out cmd)=="applied" && LoadRules().ToString()==job.arg);
            File.Delete(RuleFile);
            Console.WriteLine("Passed temporary block isolation, early release and Fleet policy command tests.");
            Console.WriteLine("Passed fleet overrides, endpoint-only blocks and managed policy denial tests.");
        } finally {
            Directory.SetCurrentDirectory(cwd);
            foreach(string f in new[]{State,Block,Trust,Ledger,Legacy,"Lists.lock",PendingImport,"Guard.log"}) File.Delete(Path.Combine(tmp,f));
            Directory.Delete(tmp);
        }
        Probe("Application");
        Check(SameAddresses("2001:db8::1-2001:db8::1","2001:db8::1"));
        Console.WriteLine("Passed event query syntax on Application channel and IPv6 normalization.");
        Console.WriteLine("Passed persistence, deduplication, manual removal, reblocking and trusted IP tests.");
        Console.WriteLine("Passed parsing, filtering, timers, reset, isolation and firewall planning tests.");
    }
    static void Main(string[] args) {
        if(args.Contains("--test")) { Test(); return; }
        Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
        if(args.Contains("--upgrade-import") || args.Contains("--install-import") || args.Contains("--import") || args.Contains("--configure") || args.Contains("--disable-sharing") || args.Contains("--check-list")) {
            try { SharingCommand(args[0]); } catch(Exception ex) { Console.Error.WriteLine(ex.Message); Environment.ExitCode=1; }
            return;
        }
        if(args.Contains("--validate") || args.Contains("--probe")) {
            try {
                if(args.Contains("--validate")) {
                    Parse(File.ReadAllText(Block)); Parse(File.ReadAllText(Trust)); History.Load();
                }
                TestRules();
                dynamic policy=Com("FwPolicy2");
                int count=0;
                foreach(dynamic installed in policy.Rules) if(installed.Grouping==Group) count++;
                Console.WriteLine("Existing RdpGuard rule count: "+count);
                Probe("Security");
                Console.WriteLine("Security query succeeded.");
            } catch(Exception ex) { Console.Error.WriteLine(ex.Message); Environment.ExitCode=1; }
            return;
        }
        network=args.Contains("--network");
        Run(new Guard { ServiceName="RdpGuard" });
    }
}
