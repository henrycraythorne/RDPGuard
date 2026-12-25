using System;
using System.Drawing;
using System.Windows.Forms;
using System.IO;
using System.Linq;
using System.ServiceProcess;

partial class Manager : Form {
    TabControl tabs;
    Panel searchBar;
    LocalNetworks networks=new LocalNetworks();
    System.Collections.Generic.HashSet<string> manualAllowed=new System.Collections.Generic.HashSet<string>();
    Control host;
    readonly Color ink=Color.FromArgb(23,43,65), blue=Color.FromArgb(21,87,156);
    Label service,update,note;
    ListView[] lists=new ListView[2];
    Label zoneCaption;
    TextBox search;
    Tuple<string,string>[][] cached=new Tuple<string,string>[2][];
    Label[] titles=new Label[2];
    TextBox[] fields=new TextBox[2];
    Timer timer=new Timer{Interval=4000};
    readonly Timer lifecycle=new Timer{Interval=1000};
    readonly System.Diagnostics.Stopwatch uptime=System.Diagnostics.Stopwatch.StartNew();
    bool updateRunning;
    internal static bool RestartDue(TimeSpan elapsed,bool upgrading,bool busy) {
        return !busy && (upgrading || elapsed>=TimeSpan.FromMinutes(15));
    }
    void CheckRestart() {
        bool upgrade=File.Exists("Manager.update");
        if(!RestartDue(uptime.Elapsed,upgrade,updateRunning || (!upgrade && !Enabled) || Disposing || IsDisposed)) return;
        lifecycle.Stop();
        try {
            string path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Deploy.ps1");
            if(!File.Exists(path)) throw new FileNotFoundException("Missing Deploy.ps1.");
            var info=new System.Diagnostics.ProcessStartInfo {
                FileName=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+path+"\" -ReopenOnly -ManagerPid "+System.Diagnostics.Process.GetCurrentProcess().Id+
                    " -ViewIndex "+tabs.SelectedIndex+(WindowState==FormWindowState.Minimized?" -Minimized":""),
                UseShellExecute=false,CreateNoWindow=true
            };
            using(var helper=System.Diagnostics.Process.Start(info)) {
                if(helper==null) throw new InvalidOperationException("Could not launch the restart helper.");
            }
            if(upgrade) Application.Exit(); else Close();
        } catch(Exception ex) { note.Text="Restart failed: "+ex.Message; uptime.Restart(); lifecycle.Start(); }
    }
    Label Caption(string text,int x,int y,int width,int height,float size,bool bold,Color color) {
        var label=new Label{Text=text,Bounds=new Rectangle(x,y,width,height),ForeColor=color,
            Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular),TextAlign=ContentAlignment.MiddleLeft};
        (host??this).Controls.Add(label); return label;
    }
    Button ActionButton(string text,int x,int y,int width,Color color,EventHandler click) {
        var btn=new Button{Text=text,Bounds=new Rectangle(x,y,width,34),FlatStyle=FlatStyle.Flat,
            BackColor=color,ForeColor=Color.White,Cursor=Cursors.Hand};
        btn.FlatAppearance.BorderSize=0; btn.Click+=click; (host??this).Controls.Add(btn); return btn;
    }
    Manager() {
        Text="RDPGuard Manager"; Icon=SystemIcons.Shield; StartPosition=FormStartPosition.CenterScreen;
        Font=new Font("Segoe UI",10); BackColor=Color.FromArgb(244,247,251);
        ClientSize=new Size(880,638); FormBorderStyle=FormBorderStyle.FixedDialog; MaximizeBox=false;
        Caption("RDPGuard",20,10,168,40,19,true,ink);
        service=Caption("",186,15,246,34,10,true,ink);
        ActionButton("Fleet",442,14,100,blue,Fleet);
        ActionButton("GitHub publishing",554,14,180,ink,Publishing);
        ActionButton("Refresh",746,14,114,blue,delegate { Reload(); RefreshTab(true); });
        tabs=new TabControl{Bounds=new Rectangle(20,66,840,468),SizeMode=TabSizeMode.Fixed,ItemSize=new Size(204,36)};
        foreach(string title in new[]{"Blocked IPs","Allowed IPs","Ports","Windows Update"})
            tabs.TabPages.Add(new TabPage(title){BackColor=Color.White,ForeColor=ink});
        Controls.Add(tabs);
        searchBar=new Panel{Bounds=new Rectangle(12,8,804,40)};
        host=searchBar;
        Caption("Search IP",0,2,90,34,10,true,ink);
        search=new TextBox{Bounds=new Rectangle(92,6,607,28),AccessibleName="Search blocked and allowed IPs"};
        searchBar.Controls.Add(search);
        ActionButton("Clear",710,2,94,blue,delegate { search.Clear(); search.Focus(); });
        search.TextChanged+=delegate { RenderLists(); };
        search.KeyDown+=delegate(object sender,KeyEventArgs e) {
            if(e.KeyCode==Keys.Escape) { e.SuppressKeyPress=true; search.Clear(); }
        };
        KeyPreview=true;
        KeyDown+=delegate(object sender,KeyEventArgs e) {
            if(e.Control && e.KeyCode==Keys.F && tabs.SelectedIndex<2) { e.SuppressKeyPress=true; search.Focus(); search.SelectAll(); }
        };
        PanelFor(0,12,Color.FromArgb(170,49,53));
        PanelFor(1,12,Color.FromArgb(12,113,87));
        tabs.TabPages[0].Controls.Add(searchBar);
        BuildPortTab(); BuildUpdateTab(); BindSorting(); host=null;
        note=Caption("Temporary blocks stay local. Only permanent public blocks are shared.",20,535,840,40,10,false,ink);
        zoneCaption=Caption("",20,572,620,26,9,true,ink);
        update=Caption("",20,598,620,30,9,false,ink);
        ActionButton("Update RDPGuard",666,581,194,blue,CheckNow);
        tabs.SelectedIndexChanged+=delegate { RefreshTab(false); };
        timer.Tick+=delegate { Reload(); }; lifecycle.Tick+=delegate { CheckRestart(); };
        Shown+=delegate { Reload(); timer.Start(); lifecycle.Start(); };
        FormClosed+=delegate { lifecycle.Dispose(); timer.Dispose(); };
    }
    void Fleet(object sender,EventArgs args) {
        using(var dialog=new Form {Text="Fleet reporting",Icon=Icon,Font=Font,ClientSize=new Size(548,265),
                StartPosition=FormStartPosition.CenterParent,FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false}) {
            var link=new LinkLabel {Text=Guard.FleetUrl,Bounds=new Rectangle(18,12,510,28)};
            link.LinkClicked+=delegate { try { System.Diagnostics.Process.Start(Guard.FleetUrl); } catch { MessageBox.Show(dialog,Guard.FleetUrl); } };
            var info=new Label {Bounds=new Rectangle(18,44,510,54),Text="Automatic enrollment sends the server name, version and public blocked IPs every five minutes. A trusted key is optional."};
            var key=new TextBox {Bounds=new Rectangle(18,104,510,30),UseSystemPasswordChar=true,AccessibleName="Endpoint key",MaxLength=128};
            var status=new Label {Bounds=new Rectangle(18,144,510,56),Text=Guard.Enrolled?(Guard.ManualFleet?"Trusted key stored.":"Automatic registration enabled. No key entry needed."):"Reporting disabled locally. Connect with a trusted key to resume."};
            var remove=new Button {Bounds=new Rectangle(18,210,144,36),Text="Disconnect",Enabled=Guard.Enrolled};
            var save=new Button {Bounds=new Rectangle(378,210,150,36),Text="Connect"};
            bool busy=false;
            dialog.FormClosing+=delegate(object o,FormClosingEventArgs e){ e.Cancel=busy; };
            remove.Click+=delegate {
                try { Guard.Disconnect(); note.Text="Reporting disabled. Revoke the endpoint key on the dashboard."; dialog.Close(); }
                catch { status.Text="Could not remove the local key."; }
            };
            save.Click+=async delegate {
                var token=key.Text.Trim(); key.Clear(); key.ClearUndo();
                busy=true; save.Enabled=remove.Enabled=false; status.Text="Sending registration and current blocks...";
                try {
                    await System.Threading.Tasks.Task.Run(()=>Guard.Enroll(token));
                    status.Text="Registered successfully. The service will send reports automatically.";
                } catch(ArgumentException) { status.Text="Paste the 64-character endpoint key from the dashboard."; }
                catch { status.Text="Registration failed. Check the endpoint key, tunnel route, local lists and permissions."; }
                finally { token=null; busy=false; save.Enabled=true; remove.Enabled=Guard.Enrolled; }
            };
            dialog.Controls.AddRange(new Control[]{link,info,key,status,remove,save});
            dialog.ShowDialog(this);
        }
    }
    void Publishing(object sender,EventArgs args) {
        using(var dialog=new Form {Text="GitHub publishing",Icon=Icon,Font=Font,BackColor=BackColor,
            ClientSize=new Size(536,320),FormBorderStyle=FormBorderStyle.FixedDialog,
            StartPosition=FormStartPosition.CenterParent,MaximizeBox=false,MinimizeBox=false}) {
            var info=new Label {Bounds=new Rectangle(18,14,500,80),ForeColor=ink,
                Text="Public blocked IPs will be added to GitHub history. Trusted and private addresses are excluded. Select only henrycraythorne/RDPGuard and give Contents read and write access. This also permits code changes."};
            var link=new LinkLabel {Bounds=new Rectangle(18,99,500,24),Text="Open GitHub to create a fine-grained token",LinkColor=blue};
            link.LinkClicked+=delegate {
                try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("https://github.com/settings/personal-access-tokens/new?name=RDPGuard%20publisher&target_name=henrycraythorne&expires_in=90&contents=write") { UseShellExecute=true }); }
                catch { MessageBox.Show(dialog,"Open the token setup link in README.md."); }
            };
            var label=new Label {Bounds=new Rectangle(18,130,500,24),Text=Guard.Configured?
                "Token configured. Paste a replacement to rotate it.":"Paste a token for this server."};
            var box=new TextBox {Bounds=new Rectangle(18,157,500,28),UseSystemPasswordChar=true,MaxLength=512,AccessibleName="GitHub token"};
            var status=new Label {Bounds=new Rectangle(18,194,500,62),Text="Stored locally with Windows encryption. Do not share the token.",ForeColor=ink};
            var save=new Button {Bounds=new Rectangle(327,265,191,36),Text="Save and publish",BackColor=blue,ForeColor=Color.White,FlatStyle=FlatStyle.Flat};
            var disable=new Button {Bounds=new Rectangle(18,265,176,36),Text="Disable publishing",Enabled=Guard.Configured};
            bool busy=false;
            dialog.FormClosing+=delegate(object o,FormClosingEventArgs e){ if(busy && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
            disable.Click+=delegate {
                try { Guard.DisableSharing(); note.Text="Publishing disabled. Revoke unused tokens on GitHub."; dialog.Close(); }
                catch { status.Text="Could not remove the stored credential. Check local permissions."; }
            };
            save.Click+=async delegate {
                string token=box.Text.Trim(); box.Clear(); box.ClearUndo();
                busy=true; save.Enabled=disable.Enabled=box.Enabled=false;
                status.Text="Checking access to the shared list...";
                try {
                    await System.Threading.Tasks.Task.Run(()=>Guard.ConfigureSharing(token));
                    note.Text="Token saved. Read access verified. Check Guard.log after the first upload to confirm write access.";
                    busy=false; dialog.Close();
                } catch(ArgumentException) { status.Text="Paste a fine-grained token from GitHub."; }
                catch { status.Text="Could not verify or store the token. Check GitHub access, the network and local permissions."; }
                finally {
                    token=null; busy=false;
                    if(!dialog.IsDisposed) { save.Enabled=box.Enabled=true; disable.Enabled=Guard.Configured; }
                }
            };
            dialog.Controls.AddRange(new Control[]{info,link,label,box,status,disable,save});
            dialog.ActiveControl=box;
            dialog.ShowDialog(this);
        }
    }
    async void CheckNow(object sender,EventArgs args) {
        var button=(Button)sender;
        updateRunning=true;
        button.Enabled=false; button.Text="Checking...";
        note.Text="Checking GitHub. A newer version will install immediately.";
        try {
            var candidate=await System.Threading.Tasks.Task.Run(()=>Guard.FindRelease());
            Version latest=candidate.Version;
            if(IsDisposed) return;
            if(latest<=Guard.Current) {
                note.Text="No newer version available.";
                File.WriteAllText("UpdateStatus.txt","Up to date   |   "+DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm")+" UTC");
                Reload();
                return;
            }
            var start=Guard.UpdateCommand(candidate,System.Diagnostics.Process.GetCurrentProcess().Id);
            using(var updater=System.Diagnostics.Process.Start(start)) {
                if(updater==null) throw new Exception("Unable to start the updater.");
            }
            Close();
        } catch(Exception ex) {
            if(!IsDisposed) note.Text="Update failed: "+ex.Message;
        } finally {
            updateRunning=false;
            if(!IsDisposed) { button.Text="Update RDPGuard"; button.Enabled=true; }
        }
    }
    void PanelFor(int i,int x,Color color) {
        host=tabs.TabPages[i];
        titles[i]=Caption("",x,51,275,34,12,true,color);
        var field=fields[i]=new TextBox{Bounds=new Rectangle(300,55,412,28),AccessibleName=i==0?"IP to block":"IP to allow"};
        host.Controls.Add(field);
        var add=ActionButton(i==0?"Block":"Allow",722,51,94,color,delegate { Change(i,true); });
        field.KeyDown+=delegate(object sender,KeyEventArgs e) { if(e.KeyCode==Keys.Enter) {e.SuppressKeyPress=true;add.PerformClick();} };
        var list=lists[i]=Table(94,270,i==0?"Blocked IPs":"Allowed IPs");
        list.Columns.Add(i==0?"IP address":"IP address or network",i==0?266:334);
        list.Columns.Add("Added (server time)",207);
        list.Columns.Add("Status",i==0?298:230);
        ActionButton("Remove selected",636,376,180,ink,delegate { Change(i,false); });
        if(i==0) {
            ActionButton("Temporary block",12,376,170,color,delegate { RuleEditor(true); });
            ActionButton("Blocking rules",190,376,148,blue,delegate { RuleEditor(false); });
            summary=Caption("",350,370,280,46,9,false,ink);
        } else Caption("Automatic networks follow the server adapters and cannot be removed.",x,371,616,44,9,false,ink);
    }
    Label summary;
    System.Collections.Generic.Dictionary<string,string> temporary=new System.Collections.Generic.Dictionary<string,string>();
    void RuleEditor(bool timed) {
        try {
            var r=Guard.LoadRules();
            using(var dialog=new Form {Text=timed?"Temporary block":"Blocking rules for "+Environment.MachineName,
                    Font=Font,Icon=Icon,ClientSize=new Size(470,278),FormBorderStyle=FormBorderStyle.FixedDialog,
                    MaximizeBox=false,MinimizeBox=false,StartPosition=FormStartPosition.CenterParent}) {
                var address=new TextBox {Bounds=new Rectangle(18,38,434,30),Text=fields[0].Text,Visible=timed};
                dialog.Controls.Add(address);
                var inputs=new NumericUpDown[3];
                for(int i=0;i<3;i++) {
                    string title=new[]{"Total failures per IP","Block duration in minutes","Timed releases before permanent block"}[i];
                    dialog.Controls.Add(new Label {Bounds=new Rectangle(18,16+48*i,316,30),
                        Text=timed && i==0?"IP address":title,Visible=!timed || i!=2});
                    inputs[i]=new NumericUpDown {Bounds=new Rectangle(344,14+48*i,108,28),
                        Minimum=i==2?0:1,Maximum=new[]{1000,10080,100}[i],Value=new[]{r.Failures,r.Minutes,r.Releases}[i],Visible=!timed || i==1};
                    dialog.Controls.Add(inputs[i]);
                }
                if(timed) { inputs[1].Top=85; dialog.Controls[3].Top=87; }
                dialog.Controls.Add(new Label{Bounds=new Rectangle(18,149,432,64),Text=timed?
                    "Blocks all traffic on this server only. This timer does not use an automatic release.":
                    "Failures accumulate across time. Each release starts a new count. Zero releases means permanent on the first threshold. Active timers keep their expiry."});
                var save=new Button {Text=timed?"Block temporarily":"Save rules",Bounds=new Rectangle(267,225,185,36),DialogResult=DialogResult.OK};
                dialog.Controls.Add(save); dialog.AcceptButton=save;
                if(dialog.ShowDialog(this)!=DialogResult.OK) return;
                if(timed) Guard.Temporary(address.Text,(int)inputs[1].Value);
                else Guard.SaveRules(String.Join(",",inputs.Select(n=>((int)n.Value).ToString())));
                if(timed) fields[0].Clear();
                note.Text=timed?"Local timer saved. The service updates firewall rules on the next scan.":"Server rules saved.";
                Reload();
            }
        } catch(Exception ex) { MessageBox.Show(this,ex.Message,"Change failed"); }
    }
    void Change(int i,bool add) {
        string ip=add?fields[i].Text.Trim():(lists[i].SelectedItems.Count==0?null:lists[i].SelectedItems[0].Text);
        if(String.IsNullOrEmpty(ip)) { MessageBox.Show(add?"Enter an IP address.":"Select an address first."); return; }
        if(!add && ip.Contains("/")) { MessageBox.Show(this,"This local network is managed automatically."); return; }
        string action=add?(i==0?"Block all traffic to and from ":"Exempt from automatic blocking: "):(i==0?"Unblock ":"Remove exemption for ");
        if(MessageBox.Show(this,action+ip+"?","Confirm change",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
        try {
            Guard.Edit(i==1,add,ip);
            if(add) fields[i].Clear();
            note.Text="Saved "+ip+". Check Guard.log to confirm firewall synchronization.";
        } catch(Exception ex) { MessageBox.Show(this,ex.Message,"Change failed"); }
        Reload();
    }
    string IPStatus(int i,string value) {
        if(i==1) return value.Contains("/")?"Automatic local network":"Allowed";
        if(networks.Contains(value)) return "Exempt (local)";
        if(temporary.ContainsKey(value) && !manualAllowed.Contains(value)) return temporary[value];
        return manualAllowed.Contains(value)?"Exempt (allowed)":"Blocked";
    }
    void RenderLists() {
        for(int i=0;i<2;i++) {
            if(cached[i]==null) continue;
            var rows=Guard.FilterRows(cached[i],search.Text); var list=lists[i];
            if(i==1 && search.Text.Trim().Length>0 && networks.Contains(search.Text.Trim()))
                rows=rows.Concat(cached[i].Where(r=>r.Item1.Contains("/") && networks.InRange(r.Item1,search.Text.Trim()))).Distinct().ToArray();
            string count=rows.Length.ToString();
            if(!String.IsNullOrWhiteSpace(search.Text)) count+=" of "+cached[i].Length;
            titles[i].Text=(i==0?"Blocked":"Allowed")+"  ("+count+")";
            var snapshot=rows.Select(r=>{
                long ticks; addedTicks[i].TryGetValue(r.Item1,out ticks);
                return r.Item1+"|"+r.Item2+"|"+ticks+"|"+IPStatus(i,r.Item1);
            }).ToArray();
            if(lastView[i]!=null && lastView[i].SequenceEqual(snapshot)) continue;
            string selected=list.SelectedItems.Count==0?null:list.SelectedItems[0].Text;
            list.BeginUpdate();
            try {
                list.Items.Clear();
                foreach(var row in rows) {
                    var entry=new ListViewItem(new[]{row.Item1,row.Item2,IPStatus(i,row.Item1)}) { ToolTipText=row.Item1+"  |  "+row.Item2 };
                    long ticks; addedTicks[i].TryGetValue(row.Item1,out ticks);
                    entry.Tag=ticks;
                    list.Items.Add(entry);
                    if(row.Item1==selected) entry.Selected=true;
                }
            } finally { list.EndUpdate(); }
            ((ColumnOrder)list.Tag).Apply();
            lastView[i]=snapshot;
            if(list.SelectedItems.Count>0) list.SelectedItems[0].EnsureVisible();
        }
    }
    void Reload() {
        try { using(var sc=new ServiceController("RdpGuard")) service.Text="Service: "+sc.Status; }
        catch { service.Text="Service unavailable"; }
        try {
            var zone=Guard.ServerZone();
            zoneCaption.Text="Server time zone: "+zone.Id;
            cached[0]=Guard.Rows(false,zone,addedTicks[0]);
            var rules=Guard.LoadRules();
            summary.Text=rules.Failures+" failures / "+rules.Minutes+" min block\n"+rules.Releases+" timed releases before permanent";
            temporary.Clear();
            var extra=new System.Collections.Generic.List<Tuple<string,string>>();
            foreach(var pair in Guard.ActiveTimers()) {
                if(addedTicks[0].ContainsKey(pair.Key)) continue;
                var p=pair.Value;
                addedTicks[0][pair.Key]=p.Start;
                extra.Add(Tuple.Create(pair.Key,Guard.ServerTime(new DateTime(p.Start,DateTimeKind.Utc),zone)));
                temporary[pair.Key]=(p.Manual?"Manual":"Timed #"+p.Count)+" until "+Guard.ServerTime(new DateTime(p.End,DateTimeKind.Utc),zone);
            }
            cached[0]=cached[0].Concat(extra).ToArray();
            networks=LocalNetworks.Read();
            var manual=Guard.Rows(true,zone,addedTicks[1]);
            manualAllowed=new System.Collections.Generic.HashSet<string>(manual.Select(row=>row.Item1));
            cached[1]=networks.Names.Select(n=>Tuple.Create(n,"Automatic")).Concat(manual).ToArray();
            RenderLists();
            update.Text="v"+Guard.Current.ToString(3)+"    |    "+(File.Exists("UpdateStatus.txt")?Guard.LocalStatus(File.ReadAllText("UpdateStatus.txt"),zone):"Waiting for update check");
        } catch(Exception ex) { note.Text=ex.Message; }
    }
    [STAThread] static void Main(string[] args) {
        Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
        Application.EnableVisualStyles();
        var manager=new Manager();
        int index;
        if(args.Length>0 && Int32.TryParse(args[0],out index) && index>=0 && index<4)
            manager.Shown+=delegate { manager.tabs.SelectedIndex=index; };
        if(args.Contains("--minimized")) manager.WindowState=FormWindowState.Minimized;
        Application.Run(manager);
    }
}
