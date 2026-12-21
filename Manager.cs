using System;
using System.Drawing;
using System.Windows.Forms;
using System.IO;
using System.Linq;
using System.ServiceProcess;

class Manager : Form {
    readonly Color ink=Color.FromArgb(23,43,65), blue=Color.FromArgb(21,87,156);
    Label service,update,note;
    ListBox[] lists=new ListBox[2];
    Label[] titles=new Label[2];
    TextBox[] fields=new TextBox[2];
    Timer timer=new Timer{Interval=4000};
    Label Caption(string text,int x,int y,int width,int height,float size,bool bold,Color color) {
        var label=new Label{Text=text,Bounds=new Rectangle(x,y,width,height),ForeColor=color,
            Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular),TextAlign=ContentAlignment.MiddleLeft};
        Controls.Add(label); return label;
    }
    Button ActionButton(string text,int x,int y,int width,Color color,EventHandler click) {
        var btn=new Button{Text=text,Bounds=new Rectangle(x,y,width,34),FlatStyle=FlatStyle.Flat,
            BackColor=color,ForeColor=Color.White,Cursor=Cursors.Hand};
        btn.FlatAppearance.BorderSize=0; btn.Click+=click; Controls.Add(btn); return btn;
    }
    Manager() {
        Text="RDPGuard Manager"; Icon=SystemIcons.Shield; StartPosition=FormStartPosition.CenterScreen;
        Font=new Font("Segoe UI",10); BackColor=Color.FromArgb(244,247,251);
        ClientSize=new Size(704,500); FormBorderStyle=FormBorderStyle.FixedDialog; MaximizeBox=false;
        Caption("RDPGuard",20,10,168,40,19,true,ink);
        service=Caption("",195,15,370,34,10,true,ink);
        ActionButton("Refresh",570,14,114,blue,delegate { Reload(); });
        Caption("5 failures in 10 minutes    /    All ports and protocols    /    Both directions",22,52,660,26,10,false,ink);
        PanelFor(0,20,Color.FromArgb(170,49,53));
        PanelFor(1,362,Color.FromArgb(12,113,87));
        note=Caption("Allowed addresses take priority. Changes normally apply in a few seconds.",20,408,664,46,10,false,ink);
        update=Caption("",20,449,486,48,9,false,ink);
        ActionButton("Check for updates",514,456,170,blue,CheckNow);
        timer.Tick+=delegate { Reload(); }; Shown+=delegate { Reload(); timer.Start(); };
        FormClosed+=delegate { timer.Dispose(); };
    }
    async void CheckNow(object sender,EventArgs args) {
        var button=(Button)sender;
        button.Enabled=false; button.Text="Checking...";
        note.Text="Checking GitHub. A newer version will install immediately.";
        try {
            Version latest=await System.Threading.Tasks.Task.Run(()=>Guard.FetchLatest());
            if(IsDisposed) return;
            if(latest<=Guard.Current) {
                note.Text="No newer version available.";
                File.WriteAllText("UpdateStatus.txt","Up to date   |   "+DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm")+" UTC");
                Reload();
                return;
            }
            string script=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Deploy.ps1");
            if(!File.Exists(script)) throw new FileNotFoundException("Missing Deploy.ps1. Reinstall using the GitHub Pages command.");
            var start=new System.Diagnostics.ProcessStartInfo {
                FileName=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments="-NoProfile -ExecutionPolicy Bypass -File \""+script+"\" -ManagerPid "+System.Diagnostics.Process.GetCurrentProcess().Id+" -ExpectedVersion "+latest,
                UseShellExecute=false, CreateNoWindow=true
            };
            using(var updater=System.Diagnostics.Process.Start(start)) {
                if(updater==null) throw new Exception("Unable to start the updater.");
            }
            Close();
        } catch(Exception ex) {
            if(!IsDisposed) note.Text="Update failed: "+ex.Message;
        } finally {
            if(!IsDisposed) { button.Text="Check for updates"; button.Enabled=true; }
        }
    }
    void PanelFor(int i,int x,Color color) {
        titles[i]=Caption("",x,88,322,32,12,true,color);
        var field=fields[i]=new TextBox{Bounds=new Rectangle(x,129,237,28),AccessibleName=i==0?"IP to block":"IP to allow"};
        Controls.Add(field);
        var add=ActionButton(i==0?"Block":"Allow",x+244,125,78,color,delegate { Change(i,true); });
        field.KeyDown+=delegate(object sender,KeyEventArgs e) { if(e.KeyCode==Keys.Enter) {e.SuppressKeyPress=true;add.PerformClick();} };
        var list=lists[i]=new ListBox{Bounds=new Rectangle(x,171,322,184),IntegralHeight=false,
            HorizontalScrollbar=true,BorderStyle=BorderStyle.FixedSingle,ForeColor=ink,AccessibleName=i==0?"Blocked IPs":"Allowed IPs"};
        Controls.Add(list);
        ActionButton("Remove selected",x,366,322,ink,delegate { Change(i,false); });
    }
    void Change(int i,bool add) {
        string ip=add?fields[i].Text.Trim():lists[i].SelectedItem as string;
        if(String.IsNullOrEmpty(ip)) { MessageBox.Show(add?"Enter an IP address.":"Select an address first."); return; }
        string action=add?(i==0?"Block all traffic to and from ":"Exempt from automatic blocking: "):(i==0?"Unblock ":"Remove exemption for ");
        if(MessageBox.Show(this,action+ip+"?","Confirm change",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
        try {
            Guard.Edit(i==1,add,ip);
            if(add) fields[i].Clear();
            note.Text="Saved "+ip+". Check Guard.log to confirm firewall synchronization.";
        } catch(Exception ex) { MessageBox.Show(this,ex.Message,"Change failed"); }
        Reload();
    }
    void Reload() {
        try { using(var sc=new ServiceController("RdpGuard")) service.Text="Service: "+sc.Status; }
        catch { service.Text="Service unavailable"; }
        try {
            for(int i=0;i<2;i++) {
                var ips=Guard.ListIPs(i==1); var list=lists[i];
                titles[i].Text=(i==0?"Blocked":"Allowed")+"  ("+ips.Length+")";
                if(list.Items.Cast<string>().SequenceEqual(ips)) continue;
                string selected=list.SelectedItem as string;
                list.BeginUpdate(); list.Items.Clear(); list.Items.AddRange(ips);
                if(selected!=null) list.SelectedItem=selected;
                list.EndUpdate();
            }
            update.Text="v"+Guard.Current.ToString(3)+"    |    "+(File.Exists("UpdateStatus.txt")?File.ReadAllText("UpdateStatus.txt"):"Waiting for update check");
        } catch(Exception ex) { note.Text=ex.Message; }
    }
    [STAThread] static void Main() {
        Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
        Application.EnableVisualStyles();
        Application.Run(new Manager());
    }
}

