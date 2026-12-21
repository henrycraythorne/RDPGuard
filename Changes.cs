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
    internal static string[] ListIPs(bool allow) {
        return Parse(File.ReadAllText(allow?Trust:Block)).OrderBy(x=>x).ToArray();
    }
    internal static void Edit(bool allow,bool add,string input) {
        string ip=Address(input.Trim());
        if(ip==null) throw new FormatException("Enter a single valid IPv4 or IPv6 address.");
        using(ListLock()) {
            string path=allow?Trust:Block;
            var lines=File.ReadAllLines(path).ToList();
            var values=Parse(String.Join("\n",lines));
            if(add) {
                if(ListIPs(!allow).Contains(ip)) throw new InvalidOperationException("Remove this IP from the other list first.");
                if(!values.Add(ip)) throw new InvalidOperationException("This address is already listed.");
                lines.Add(ip);
            } else {
                if(!values.Contains(ip)) throw new InvalidOperationException("Address already removed.");
                lines.RemoveAll(line=>Address(line.Split('#')[0].Trim())==ip);
            }
            File.WriteAllLines(path+".tmp",lines,new UTF8Encoding(false));
            File.Replace(path+".tmp",path,null);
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
    internal static Version FetchLatest() {
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var req=(HttpWebRequest)WebRequest.Create("https://raw.githubusercontent.com/henrycraythorne/RDPGuard/main/version.txt?check="+DateTime.UtcNow.Ticks);
        req.Timeout=12000; req.ReadWriteTimeout=10000; req.AllowAutoRedirect=false;
        req.UserAgent="RDPGuard-VersionCheck"; req.UseDefaultCredentials=false;
        using(var res=(HttpWebResponse)req.GetResponse())
        using(var reader=new StreamReader(res.GetResponseStream())) {
            if(res.StatusCode!=HttpStatusCode.OK) throw new IOException();
            var buf=new char[65]; int n=reader.ReadBlock(buf,0,65);
            if(n>=65) throw new FormatException();
            return ParseVersion(new string(buf,0,n));
        }
    }
    void CheckUpdates() {
        do {
            string status;
            try {
                status=CompareVersion(FetchLatest().ToString());
            } catch(Exception ex) { status="Update check failed ("+ex.GetType().Name+")"; }
            try {
                File.WriteAllText("UpdateStatus.txt",status+"   |   "+DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm")+" UTC");
                Log(status);
            } catch(Exception ex) { Log("Update status error: "+ex.Message); }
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
            File.WriteAllText(Block,"# comment\r\n192.0.2.5");
            File.WriteAllText(Trust,"");
            Edit(true,true,"2001:db8::1");
            try { Edit(false,true,"2001:db8::1"); Check(false); } catch(InvalidOperationException) {}
            Edit(false,true,"192.0.2.6"); Edit(false,false,"::ffff:192.0.2.5");
            Check(ListIPs(false).Single()=="192.0.2.6" && ListIPs(true).Single()=="2001:db8::1");
            Edit(true,false,"2001:db8::1"); Check(ListIPs(true).Length==0);
        } finally {
            Directory.SetCurrentDirectory(cwd);
            foreach(string file in new[]{Block,Trust,"Lists.lock"}) File.Delete(Path.Combine(tmp,file));
            Directory.Delete(tmp);
        }
        Console.WriteLine("Passed version checks and manager add, conflict and removal tests.");
    }
}

