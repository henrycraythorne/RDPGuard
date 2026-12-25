using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Web.Script.Serialization;

partial class Guard {
    const string ManagedPolicy="managed.policy";
    const string ReceiptFile="FleetReceipt.json";
    internal static bool Managed {
        get {
            try {
                var file=new FileInfo(ManagedPolicy);
                if(!file.Exists || file.Length!=65 || (file.Attributes&FileAttributes.ReparsePoint)!=0) return false;
                using(var hash=SHA256.Create())
                    return BitConverter.ToString(hash.ComputeHash(File.ReadAllBytes(file.FullName))).Replace("-","")==
                        "D1688FFBABB5F82BE0D03782156889A14A223E66C0F9B3DEF299E5088CFCC169";
            } catch { return false; }
        }
    }
    public sealed class FleetJob {
        public long id { get;set; }
        public long expires { get;set; }
        public string action { get;set; }
        public string arg { get;set; }
    }
    public sealed class FleetResponse {
        public string[] ips {get;set;}
        public bool more {get;set;}
        public FleetJob job {get;set;}
    }
    public sealed class Receipt {
        public long id {get;set;}
        public string status {get;set;}
    }
    static int ProfileNumber(string name) {
        switch(name) {
            case "Domain": return 1;
            case "Private": return 2;
            case "Public": return 4;
            default: throw new ArgumentException("Invalid firewall profile.");
        }
    }
    static bool FirewallState(int profile,bool? value=null) {
        object policy=Com("FwPolicy2");
        if(value.HasValue) policy.GetType().InvokeMember("FirewallEnabled",BindingFlags.SetProperty,null,policy,new object[]{profile,value.Value});
        return (bool)policy.GetType().InvokeMember("FirewallEnabled",BindingFlags.GetProperty,null,policy,new object[]{profile});
    }
    static string ProfileStates() {
        var result=new StringBuilder();
        foreach(int profile in new[]{1,2,4}) {
            try { result.Append(FirewallState(profile)?'1':'0'); }
            catch { result.Append('?'); }
        }
        return result.ToString();
    }
    static string ApplyJob(FleetJob job,out ProcessStartInfo launch) {
        launch=null;
        if(job.id<1 || job.expires<=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() || !Enrolled) return "denied";
        switch(job.action) {
            case "rules":
                SaveRules(job.arg);
                return "applied";
            case "temporary":
                var parts=job.arg.Split(',');
                int duration;
                if(parts.Length!=2 || !PublicIP(parts[0]) || !int.TryParse(parts[1],out duration)) return "denied";
                Temporary(parts[0],duration);
                return "applied";
            case "block":
            case "unblock":
                if(!PublicIP(job.arg) || Address(job.arg)!=job.arg) return "denied";
                Edit(false,job.action=="block",job.arg,true);
                return "applied";
            case "update":
                if(job.arg!="" || File.Exists("Manager.update")) return "denied";
                var release=FindRelease();
                if(release.Version<=Current) return "current";
                launch=UpdateCommand(release,0);
                return "started";
            case "profile-on":
            case "profile-off":
                if(!Managed) return "denied";
                bool enable=job.action=="profile-on";
                return FirewallState(ProfileNumber(job.arg),enable)==enable?"applied":"failed";
            case "uninstall":
                if(!Managed || job.arg!="" || File.Exists("Manager.update")) return "denied";
                string path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Setup.ps1");
                if(!File.Exists(path)) return "failed";
                launch=new ProcessStartInfo {
                    FileName=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
                    Arguments="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+path+"\" -Remove -FleetRemoval",
                    WorkingDirectory=AppDomain.CurrentDomain.BaseDirectory,UseShellExecute=false,CreateNoWindow=true
                };
                return "started";
            default: return "denied";
        }
    }
    static FleetResponse Exchange(string token,bool poll,string after,Receipt ack) {
        var serializer=new JavaScriptSerializer();
        var payload=serializer.Serialize(new {machine=Environment.MachineName,consent=Managed,profiles=ProfileStates(),poll=poll,after=after,ack=ack,rules=LoadRules().ToString()});
        return serializer.Deserialize<FleetResponse>(PostFleet(token,"/api/v2/sync",payload,262144));
    }
    static void SaveReceipt(Receipt ack) {
        File.WriteAllText(ReceiptFile+".tmp",new JavaScriptSerializer().Serialize(ack));
        if(File.Exists(ReceiptFile)) File.Replace(ReceiptFile+".tmp",ReceiptFile,null);
        else File.Move(ReceiptFile+".tmp",ReceiptFile);
    }
    static bool SyncFleet(string token,bool full) {
        var ack=File.Exists(ReceiptFile)?new JavaScriptSerializer().Deserialize<Receipt>(File.ReadAllText(ReceiptFile)):null;
        var response=Exchange(token,!full,"",ack);
        var job=response.job;
        bool changed=false;
        var shared=new HashSet<string>();
        string cursor="";
        while(full) {
            if(response.ips==null || response.ips.Length>4096 || !response.ips.All(PublicIP)) throw new InvalidDataException();
            shared.UnionWith(response.ips);
            if(shared.Count>65536) { Log("Fleet list exceeded local report capacity."); shared.Clear();break; }
            if(!response.more) break;
            string last=response.ips.Last();
            if(String.CompareOrdinal(last,cursor)<=0) throw new InvalidDataException();
            cursor=last;
            response=Exchange(token,false,cursor,null);
        }
        if(!Enrolled) return false;
        if(job!=null && (ack==null || job.id!=ack.id)) {
            ProcessStartInfo launch=null;
            ack=new Receipt{id=job.id,status="failed"};
            try {
                ack.status=ApplyJob(job,out launch);
                if(launch!=null) {
                    using(var child=Process.Start(launch)) if(child==null) ack.status="failed";
                }
            } catch(Exception ex) { ack.status="failed"; Log("Fleet action error: "+ex.GetType().Name); }
            SaveReceipt(ack);
            Log("Fleet job "+job.id+" "+ack.status);
            Exchange(token,true,"",ack);
            changed=true;
            if(launch!=null) return true;
        }
        if(full && shared.Count>0 && ImportIPs(shared,null,true)>0) changed=true;
        return changed;
    }
}
