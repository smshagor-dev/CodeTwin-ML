public class UserDao {
  public void find(javax.servlet.http.HttpServletRequest request, javax.persistence.EntityManager em) {
    String q = request.getParameter("q");
    em.createQuery("SELECT u FROM User u WHERE u.name = " + q);
  }
}
