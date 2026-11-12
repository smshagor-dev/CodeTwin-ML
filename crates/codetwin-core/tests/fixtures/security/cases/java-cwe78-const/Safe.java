public class Safe {
  public void run() throws Exception {
    Runtime.getRuntime().exec("ls");
  }
}
