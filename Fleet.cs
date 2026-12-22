using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

partial class Guard {
    internal const string FleetUrl="https://rdpguard.craythornesecurity.com";
    const string FleetFile="Fleet.dpapi";
    internal static bool Enrolled { get { return File.Exists(FleetFile); } }
    internal static void Disconnect() { File.Delete(FleetFile); }
    static string FleetPayload() {
        using(ListLock()) {
            if(!File.Exists(Block) || !File.Exists(Trust)) throw new IOException("Lists unavailable.");
            var ips=Publishable();
            if(ips.Count>65536) throw new InvalidOperationException("Report limit exceeded.");
            return new JavaScriptSerializer { MaxJsonLength=4194304 }.Serialize(new {
                machine=Environment.MachineName,
                version=typeof(Guard).Assembly.GetName().Version.ToString(3),
                blocks=ips
            });
        }
    }
    static void Report(string token) {
        if(!System.Text.RegularExpressions.Regex.IsMatch(token,@"\A[a-f0-9]{64}\z")) throw new ArgumentException();
        var bytes=Encoding.UTF8.GetBytes(FleetPayload());
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var req=(HttpWebRequest)WebRequest.Create(FleetUrl+"/api/v1/report");
        req.AllowAutoRedirect=false;
        req.Method="POST";
        req.Timeout=req.ReadWriteTimeout=20000;
        req.ContentType="application/json";
        req.ContentLength=bytes.Length;
        req.Headers["Authorization"]="Bearer "+token;
        try {
            using(var stream=req.GetRequestStream()) stream.Write(bytes,0,bytes.Length);
            using(var res=(HttpWebResponse)req.GetResponse()) {
                if(res.StatusCode!=HttpStatusCode.OK || res.ContentType!="application/json" || res.ContentLength>256)
                    throw new InvalidDataException();
                using(var reader=new StreamReader(res.GetResponseStream())) {
                    var buf=new char[257];
                    string result=new string(buf,0,reader.ReadBlock(buf,0,buf.Length));
                    if(!System.Text.RegularExpressions.Regex.IsMatch(result,@"\A\{""accepted"":\d{1,5}\}\z"))
                        throw new InvalidDataException();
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
        Log("Fleet registration succeeded.");
    }
    void FleetLoop() {
        DateTime due=DateTime.MinValue;
        do {
            try {
                if(!Enrolled) { due=DateTime.MinValue; continue; }
                if(DateTime.UtcNow<due) continue;
                var token=Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(FleetFile),null,DataProtectionScope.LocalMachine));
                Report(token);
                due=DateTime.UtcNow.AddMinutes(5);
            } catch(Exception ex) {
                Log("Fleet report failed ("+ex.GetType().Name+"). Retrying in one minute.");
                due=DateTime.UtcNow.AddMinutes(1);
            }
        } while(!stop.WaitOne(30000));
    }
}
