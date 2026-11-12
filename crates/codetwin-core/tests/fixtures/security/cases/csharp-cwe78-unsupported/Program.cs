using System.Diagnostics;
public class C {
  public void Run(Microsoft.AspNetCore.Http.HttpRequest Request) {
    Process.Start(Request.Query["cmd"]);
  }
}
