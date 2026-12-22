using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using System.Collections.Generic;
using System.Linq;

partial class Guard {
    internal const string FleetUrl="https://rdpguard.craythornesecurity.com";
    const string FleetFile="Fleet.dpapi";
    const string AutoFile="FleetAuto.dpapi", DisabledFile="Fleet.disabled";
    internal static bool Enrolled { get { return !File.Exists(DisabledFile); } }
    internal static bool ManualFleet { get { return File.Exists(FleetFile); } }
    internal static void Disconnect() { File.WriteAllText(DisabledFile,"Reporting disabled by administrator."); File.Delete(FleetFile); }
    static string AutoKey() {
        if(!File.Exists(AutoFile)) {
            byte[] bytes=new byte[32];
            using(var rng=RandomNumberGenerator.Create()) rng.GetBytes(bytes);
            StoreKey(BitConverter.ToString(bytes).Replace("-","").ToLowerInvariant(),AutoFile);
        }
        return ReadFleetKey(AutoFile);
    }
    static string ReadFleetKey(string path) {
        return Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(path),null,DataProtectionScope.LocalMachine));
    }
    static string FleetPayload() {
        using(ListLock()) {
            if(!File.Exists(Block) || !File.Exists(Trust)) throw new IOException("Lists unavailable.");
            var ips=Publishable(true).ToArray();
            if(ips.Length>65536) throw new InvalidOperationException("Report limit exceeded.");
            var tags=new Dictionary<string,char>();
            foreach(var line in File.ReadLines(Block)) {
                string ip=Address(line.Split('#')[0].Trim());
                if(ip==null) continue;
                tags[ip]=line.Contains("# source=detected ")?'D':line.Contains("# source=local ")?'L':
                    line.Contains("# source=targeted ")?'T':line.Contains("# source=fleet ")?'F':
                    line.Contains("# source=github ")?'G':'E';
            }
            // Recover old threshold detections only when an existing Guard log proves them.
            if(tags.Values.Contains('E')) foreach(string path in new[]{"Guard.old.log","Guard.log"}) {
                try {
                    if(!File.Exists(path)) continue;
                    foreach(string entry in File.ReadLines(path)) {
                        if(!entry.EndsWith(" after reaching the failed logon threshold",StringComparison.Ordinal)) continue;
                        string[] fields=entry.Split(' ');
                        if(fields.Length>3 && fields[1]=="Added" && tags.ContainsKey(fields[2]) && tags[fields[2]]=='E')
                            tags[fields[2]]='D';
                    }
                } catch(IOException) { }
            }
            return new JavaScriptSerializer { MaxJsonLength=8388608 }.Serialize(new {
                machine=Environment.MachineName,
                version=typeof(Guard).Assembly.GetName().Version.ToString(3),
                blocks=ips,kinds=new string(ips.Select(ip=>tags[ip]).ToArray())
            });
        }
    }
    static void Report(string token,bool register=false) {
        if(!System.Text.RegularExpressions.Regex.IsMatch(token,@"\A[a-f0-9]{64}\z")) throw new ArgumentException();
        string payload=register?new JavaScriptSerializer().Serialize(new {
            machine=Environment.MachineName,version=Current.ToString(3)
        }):FleetPayload();
        string result=PostFleet(token,register?"/api/v1/register":"/api/v1/report",payload,256);
        if(register?result!="{\"registered\":true}":!System.Text.RegularExpressions.Regex.IsMatch(result,@"\A\{""accepted"":\d{1,5}\}\z"))
            throw new InvalidDataException();
    }
    static string PostFleet(string token,string path,string payload,int limit) {
        var bytes=Encoding.UTF8.GetBytes(payload);
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var req=(HttpWebRequest)WebRequest.Create(FleetUrl+path);
        req.AllowAutoRedirect=false;
        req.Method="POST";
        req.Timeout=req.ReadWriteTimeout=20000;
        req.ContentType="application/json";
        req.ContentLength=bytes.Length;
        req.Headers["Authorization"]="Bearer "+token;
        try {
            using(var stream=req.GetRequestStream()) stream.Write(bytes,0,bytes.Length);
            using(var res=(HttpWebResponse)req.GetResponse()) {
                if(res.StatusCode!=HttpStatusCode.OK || res.ContentType.Split(';')[0]!="application/json" || res.ContentLength>limit)
                    throw new InvalidDataException();
                using(var reader=new StreamReader(res.GetResponseStream())) {
                    var buf=new char[limit+1];
                    string result=new string(buf,0,reader.ReadBlock(buf,0,buf.Length));
                    if(result.Length>limit) throw new InvalidDataException();
                    return result;
                }
            }
        } catch(WebException ex) {
            if(ex.Response!=null) ex.Response.Dispose();
            throw;
        }
    }
    internal static void Enroll(string key) {
        Report(key);
        StoreKey(key,FleetFile);
        File.Delete(DisabledFile);
        Log("Fleet registration succeeded.");
    }
    void FleetLoop() {
        DateTime due=DateTime.MinValue;
        string registered=null;
        do {
            try {
                if(!Enrolled) { due=DateTime.MinValue; continue; }
                bool manual=ManualFleet;
                var token=manual?ReadFleetKey(FleetFile):AutoKey();
                if(registered!=token) due=DateTime.MinValue;
                if(!manual && registered!=token) {
                    Report(token,true);
                    registered=token;
                    Log("Automatic fleet registration confirmed.");
                }
                if(!Enrolled || manual!=ManualFleet) continue;
                registered=token;
                bool full=DateTime.UtcNow>=due;
                if(full) {
                    Report(token);
                    due=DateTime.UtcNow.AddMinutes(5);
                }
                if(SyncFleet(token,full)) due=DateTime.MinValue;
            } catch(Exception ex) {
                registered=null;
                Log("Fleet report failed ("+ex.GetType().Name+"). Retrying in one minute.");
                due=DateTime.UtcNow.AddMinutes(1);
            }
        } while(!stop.WaitOne(60000));
    }
}
