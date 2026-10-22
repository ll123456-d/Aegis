class A
  var x
  def init(x) self.x = x end
  def tostring() return "A(" + str(self.x) + ")" end
end
print(A(7))
